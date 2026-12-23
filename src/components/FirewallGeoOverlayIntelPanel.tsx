import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Ban,
  CheckCircle2,
  Compass,
  Cpu,
  Globe,
  Layers,
  Lock,
  Network,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { FirewallNode, FirewallType } from '../types/security';
import { HyperscaleFirewallRecord } from '../utils/hyperscaleFirewallFleet';
import { factualCountries, factualCountryBorders } from '../utils/geoCartography';

export type OverlayEncapsulation = 'VXLAN' | 'GENEVE' | 'UNDERLAY';
export type ThreatVectorAction = 'BLOCKED' | 'INSPECTED';
export type TargetSubnetBucket = 'IT Campus' | 'DMZ' | 'OT Subnets';

export interface GeneveTlvOption {
  optClass: string;
  type: string;
  critical: boolean;
  lengthBytes: number;
  label: string;
  value: string;
}

export interface FirewallGeoThreatVector {
  id: string;
  originCity: string;
  originCountry: string;
  originCode: string;
  originCoords: [number, number]; // [lng, lat]
  sourceIp: string;
  asn: string;
  asnOrg: string;
  encapsulation: OverlayEncapsulation;
  outerUdpPort: number | null;
  vni: number | null;
  vtepSourceIp: string | null;
  vtepDestIp: string | null;
  geneveTlvs: GeneveTlvOption[];
  innerProto: string;
  targetZone: TargetSubnetBucket;
  threatClass: string;
  severity: 'critical' | 'high' | 'medium';
  action: ThreatVectorAction;
  pps: number;
  bandwidthMbps: number;
  matchedRuleId: string;
  mtuOverheadBytes: number;
  distanceKm: number;
}

interface FirewallGeoOverlayIntelPanelProps {
  activeFw: FirewallNode;
  activeRecord?: HyperscaleFirewallRecord;
  securityZoneFilter?: 'ALL' | 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS';
  onBlockOriginIp: (
    fwId: string,
    ip: string,
    cliCommand: string
  ) => void;
  onEmitCliOutput: (output: string) => void;
}

const MAP_WIDTH = 760;
const MAP_HEIGHT = 340;

const CITY_COORDS: Record<string, [number, number]> = {
  frankfurt: [8.6821, 50.1109],
  paris: [2.3522, 48.8566],
  amsterdam: [4.9041, 52.3676],
  brussels: [4.3517, 50.8503],
  zurich: [8.5417, 47.3769],
  geneva: [6.1432, 46.2044],
  london: [-0.1276, 51.5072],
  munich: [11.582, 48.1351],
  marseille: [5.3698, 43.2965],
  stockholm: [18.0686, 59.3293],
  helsinki: [24.9384, 60.1699],
  oslo: [10.7522, 59.9139],
  dublin: [-6.2603, 53.3498],
  ashburn: [-77.4875, 39.0438],
  virginia: [-77.4875, 39.0438],
  miami: [-80.1918, 25.7617],
  newark: [-74.1724, 40.7357],
  'new york': [-74.006, 40.7128],
  atlanta: [-84.388, 33.749],
  sanjose: [-121.8863, 37.3382],
  'san jose': [-121.8863, 37.3382],
  seattle: [-122.3321, 47.6062],
  phoenix: [-112.074, 33.4484],
  denver: [-104.9903, 39.7392],
  tokyo: [139.6917, 35.6895],
  singapore: [103.8198, 1.3521],
  sydney: [151.2093, -33.8688],
  seoul: [126.978, 37.5665],
  'pointe-a-pitre': [-61.5333, 16.2411],
  guadeloupe: [-61.5333, 16.2411],
  'fort-de-france': [-61.0733, 14.6161],
  martinique: [-61.0733, 14.6161],
  saopaulo: [-46.6333, -23.5505],
  'sao paulo': [-46.6333, -23.5505],
  bogota: [-74.0721, 4.711],
};

const REGION_DEFAULT_COORDS: Record<string, [number, number]> = {
  'EU-WEST': [8.6821, 50.1109],
  'EU-NORTH': [18.0686, 59.3293],
  'US-EAST': [-77.4875, 39.0438],
  'US-WEST': [-121.8863, 37.3382],
  APAC: [103.8198, 1.3521],
  'LATAM-CARIB': [-61.5333, 16.2411],
};

function resolveNodeCoordinates(
  location: string,
  region?: string
): { coords: [number, number]; label: string } {
  const norm = location.toLowerCase();
  for (const [key, coords] of Object.entries(CITY_COORDS)) {
    if (norm.includes(key)) {
      return { coords, label: location };
    }
  }
  if (region && REGION_DEFAULT_COORDS[region]) {
    return { coords: REGION_DEFAULT_COORDS[region], label: location || region };
  }
  return { coords: [2.3522, 48.8566], label: location || 'EU-West Sovereign Edge' };
}

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

interface OriginTemplate {
  city: string;
  country: string;
  code: string;
  coords: [number, number];
  ipPrefix: string;
  asn: string;
  asnOrg: string;
  encapsulation: OverlayEncapsulation;
  innerProto: string;
  targetZone: TargetSubnetBucket;
  threatClass: string;
  severity: 'critical' | 'high' | 'medium';
  defaultAction: ThreatVectorAction;
  ruleId: string;
  basePps: number;
  baseMbps: number;
}

const ORIGIN_CATALOG: OriginTemplate[] = [
  {
    city: 'Moscow',
    country: 'Russia',
    code: 'RU',
    coords: [37.6173, 55.7558],
    ipPrefix: '185.220.101',
    asn: 'AS49505',
    asnOrg: 'Selectel Transit Relay',
    encapsulation: 'VXLAN',
    innerProto: 'TCP/445 SMBv3 + Modbus/502',
    targetZone: 'OT Subnets',
    threatClass: 'VXLAN VNI Spoofing & OT Lateral Pivot',
    severity: 'critical',
    defaultAction: 'BLOCKED',
    ruleId: 'ZTM-01',
    basePps: 14820,
    baseMbps: 192.4,
  },
  {
    city: 'Shenzhen',
    country: 'China',
    code: 'CN',
    coords: [114.0579, 22.5431],
    ipPrefix: '119.29.88',
    asn: 'AS4134',
    asnOrg: 'Chinanet Backbone Probe',
    encapsulation: 'GENEVE',
    innerProto: 'TCP/443 TLS C2 + gRPC/50051',
    targetZone: 'DMZ',
    threatClass: 'GENEVE Critical-Bit TLV Metadata Injection',
    severity: 'critical',
    defaultAction: 'BLOCKED',
    ruleId: 'ZTM-04',
    basePps: 11240,
    baseMbps: 148.7,
  },
  {
    city: 'Bucharest',
    country: 'Romania',
    code: 'RO',
    coords: [26.1025, 44.4268],
    ipPrefix: '89.34.99',
    asn: 'AS9009',
    asnOrg: 'M247 Transit Cluster',
    encapsulation: 'GENEVE',
    innerProto: 'TCP/8443 K8s API + SPIFFE Replay',
    targetZone: 'DMZ',
    threatClass: 'GENEVE East-West Service Mesh Impersonation',
    severity: 'high',
    defaultAction: 'BLOCKED',
    ruleId: 'ZTM-06',
    basePps: 8420,
    baseMbps: 104.2,
  },
  {
    city: 'Ashburn',
    country: 'United States',
    code: 'US',
    coords: [-77.4875, 39.0438],
    ipPrefix: '198.51.100',
    asn: 'AS14061',
    asnOrg: 'Cloud Botnet Egress Node',
    encapsulation: 'VXLAN',
    innerProto: 'UDP/161 SNMP + TCP/3389 RDP',
    targetZone: 'IT Campus',
    threatClass: 'Unauthorized VTEP Peering & EVPN Flood',
    severity: 'high',
    defaultAction: 'BLOCKED',
    ruleId: 'ZTM-09',
    basePps: 9310,
    baseMbps: 118.5,
  },
  {
    city: 'Tehran',
    country: 'Iran',
    code: 'IR',
    coords: [51.389, 35.6892],
    ipPrefix: '91.107.142',
    asn: 'AS58224',
    asnOrg: 'TCI Edge Scanner',
    encapsulation: 'UNDERLAY',
    innerProto: 'TCP/20000 DNP3 + IEC-104/2404',
    targetZone: 'OT Subnets',
    threatClass: 'Direct Underlay SCADA Reconnaissance',
    severity: 'critical',
    defaultAction: 'BLOCKED',
    ruleId: 'ZTM-02',
    basePps: 6180,
    baseMbps: 52.8,
  },
  {
    city: 'São Paulo',
    country: 'Brazil',
    code: 'BR',
    coords: [-46.6333, -23.5505],
    ipPrefix: '177.54.148',
    asn: 'AS262589',
    asnOrg: 'LatAm Bulletproof Proxy',
    encapsulation: 'VXLAN',
    innerProto: 'TCP/88 Kerberos + LDAP/389',
    targetZone: 'IT Campus',
    threatClass: 'Cross-Tenant VXLAN VRF Leak Attempt',
    severity: 'medium',
    defaultAction: 'INSPECTED',
    ruleId: 'ZTM-10',
    basePps: 4290,
    baseMbps: 61.3,
  },
  {
    city: 'Singapore',
    country: 'Singapore',
    code: 'SG',
    coords: [103.8198, 1.3521],
    ipPrefix: '103.145.22',
    asn: 'AS13335',
    asnOrg: 'APAC Overlay Relay',
    encapsulation: 'GENEVE',
    innerProto: 'QUIC/443 + HTTP/3 Exfil Burst',
    targetZone: 'DMZ',
    threatClass: 'GENEVE Variable TLV Exfiltration Tunnel',
    severity: 'high',
    defaultAction: 'INSPECTED',
    ruleId: 'ZTM-05',
    basePps: 7640,
    baseMbps: 134.9,
  },
  {
    city: 'Lagos',
    country: 'Nigeria',
    code: 'NG',
    coords: [3.3792, 6.5244],
    ipPrefix: '102.89.44',
    asn: 'AS29465',
    asnOrg: 'West Africa Credential Spray',
    encapsulation: 'UNDERLAY',
    innerProto: 'TCP/22 SSH + TCP/443 VPN',
    targetZone: 'IT Campus',
    threatClass: 'Underlay Perimeter Credential Stuffing',
    severity: 'medium',
    defaultAction: 'BLOCKED',
    ruleId: 'ZTM-08',
    basePps: 3890,
    baseMbps: 39.1,
  },
];

function buildNodeThreatVectors(
  activeFw: FirewallNode,
  activeRecord: HyperscaleFirewallRecord | undefined,
  targetCoords: [number, number]
): FirewallGeoThreatVector[] {
  const seed = hashString(`${activeFw.id}-${activeFw.ip}-${activeRecord?.vni ?? 10100}`);
  const baseVni = activeRecord?.vni ?? 10100;
  const tenantCode = activeRecord?.tenantShortCode ?? 'OIV-GRID';
  const trustDomain = activeRecord?.spiffeTrustDomain ?? 'spiffe://grid.aegiscore.eu';

  return ORIGIN_CATALOG.map((tpl, idx) => {
    const h = hashString(`${seed}-${idx}-${tpl.city}`);
    const lastOctet = 18 + (h % 210);
    const sourceIp = `${tpl.ipPrefix}.${lastOctet}`;
    const vniOffset = tpl.encapsulation === 'VXLAN' ? idx * 10 : idx * 25;
    const vectorVni = tpl.encapsulation === 'UNDERLAY' ? null : baseVni + vniOffset;

    const ppsFactor = 0.72 + ((h % 65) / 100);
    const pps = Math.round(tpl.basePps * ppsFactor);
    const bandwidthMbps = Number((tpl.baseMbps * ppsFactor).toFixed(1));

    const distanceKm = Math.max(
      140,
      Math.round(d3.geoDistance(tpl.coords, targetCoords) * 6371)
    );

    const geneveTlvs: GeneveTlvOption[] =
      tpl.encapsulation === 'GENEVE'
        ? [
            {
              optClass: '0x0102',
              type: '0x80',
              critical: true,
              lengthBytes: 8,
              label: 'NSX / OVN Security Group Tag',
              value: `SGT-${tenantCode}-${100 + (h % 899)}`,
            },
            {
              optClass: '0x0108',
              type: '0x04',
              critical: false,
              lengthBytes: 12,
              label: 'SPIFFE Workload SVID Hash',
              value: `${trustDomain.replace('spiffe://', '')}#${(h & 0xffff).toString(16).padStart(4, '0')}`,
            },
            {
              optClass: '0x0129',
              type: '0x81',
              critical: true,
              lengthBytes: 4,
              label: 'Zero-Trust Zone Enforcement Bit',
              value: tpl.targetZone === 'OT Subnets' ? 'PURDUE-L2-DENY' : 'DMZ-INSPECT-STRICT',
            },
          ]
        : [];

    const tlvBytes = geneveTlvs.reduce((acc, tlv) => acc + 4 + tlv.lengthBytes, 0);
    const mtuOverheadBytes =
      tpl.encapsulation === 'VXLAN'
        ? 50
        : tpl.encapsulation === 'GENEVE'
          ? 50 + tlvBytes
          : 0;

    return {
      id: `geo-${activeFw.id}-${idx + 1}`,
      originCity: tpl.city,
      originCountry: tpl.country,
      originCode: tpl.code,
      originCoords: tpl.coords,
      sourceIp,
      asn: tpl.asn,
      asnOrg: tpl.asnOrg,
      encapsulation: tpl.encapsulation,
      outerUdpPort:
        tpl.encapsulation === 'VXLAN' ? 4789 : tpl.encapsulation === 'GENEVE' ? 6081 : null,
      vni: vectorVni,
      vtepSourceIp:
        tpl.encapsulation === 'UNDERLAY' ? null : `10.254.${10 + idx}.${40 + (h % 180)}`,
      vtepDestIp: tpl.encapsulation === 'UNDERLAY' ? null : activeFw.ip,
      geneveTlvs,
      innerProto: tpl.innerProto,
      targetZone: tpl.targetZone,
      threatClass: tpl.threatClass,
      severity: tpl.severity,
      action: tpl.defaultAction,
      pps,
      bandwidthMbps,
      matchedRuleId: tpl.ruleId,
      mtuOverheadBytes,
      distanceKm,
    };
  });
}

function buildKernelBlockCommand(
  fw: FirewallNode,
  vec: FirewallGeoThreatVector,
  vrfId: string
): string {
  const ts = new Date().toISOString();
  const tableName = fw.activeDynamicTables[0]?.tableName || '<geo_threat_block>';
  const fwType: FirewallType = fw.type;

  if (vec.encapsulation === 'VXLAN') {
    if (fwType === 'linux_nftables' || fwType === 'cilium_tetragon') {
      return [
        `[${ts}] node=${fw.name} (${fw.ip}) vrf=${vrfId}`,
        `$ nft add element inet aegis_overlay vxlan_blocked_vteps { ${vec.sourceIp} timeout 24h }`,
        `$ nft insert rule inet aegis_overlay prerouting udp dport 4789 @th,112,24 ${vec.vni} ip saddr ${vec.sourceIp} counter drop comment "Drop spoofed VXLAN VNI ${vec.vni}"`,
        `OK: XDP/nftables VXLAN decap filter active · UDP/4789 VNI ${vec.vni} dropped in 0.4ms`,
      ].join('\n');
    }
    if (fwType === 'openbsd_pf' || fwType === 'opnsense') {
      return [
        `[${ts}] node=${fw.name} (${fw.ip}) vrf=${vrfId}`,
        `$ pfctl -t ${tableName} -T add ${vec.sourceIp}/32`,
        `$ ifconfig vxlan${(vec.vni ?? 10100) % 4096} -tunnel ${vec.vtepSourceIp ?? vec.sourceIp} vnetid ${vec.vni}`,
        `OK: PF table ${tableName} updated (1/1 added) · VXLAN UDP/4789 peer quarantined`,
      ].join('\n');
    }
    return [
      `[${ts}] node=${fw.name} (${fw.ip}) vrf=${vrfId}`,
      `$ aegis-ctl overlay block --encap vxlan --udp-port 4789 --vni ${vec.vni} --src ${vec.sourceIp}/32 --asn ${vec.asn}`,
      `OK: VTEP ingress ACL synced to ${fw.type} data plane · 0 packets leaked to ${vec.targetZone}`,
    ].join('\n');
  }

  if (vec.encapsulation === 'GENEVE') {
    if (fwType === 'vmware_nsxt' || fwType === 'vmware_nsx_advanced') {
      return [
        `[${ts}] node=${fw.name} (${fw.ip}) vrf=${vrfId}`,
        `$ nsxcli -c "set firewall dfw rule ${vec.matchedRuleId} action DROP encap geneve udp-port 6081 vni ${vec.vni} src ${vec.sourceIp}/32"`,
        `$ ovs-ofctl add-flow br-int "priority=500,udp,tp_dst=6081,tun_id=0x${(vec.vni ?? 10100).toString(16)},nw_src=${vec.sourceIp},actions=drop"`,
        `OK: NSX-T GENEVE TEP & Critical-TLV guard committed · UDP/6081 VNI ${vec.vni} blocked`,
      ].join('\n');
    }
    return [
      `[${ts}] node=${fw.name} (${fw.ip}) vrf=${vrfId}`,
      `$ cilium bpf tunnel delete ${vec.sourceIp} && nft insert rule inet aegis_overlay input udp dport 6081 ip saddr ${vec.sourceIp} counter drop`,
      `# Rejected GENEVE TLVs: ${vec.geneveTlvs.map((t) => `${t.optClass}/${t.type}`).join(', ')}`,
      `OK: GENEVE RFC 8926 tunnel endpoint quarantined on ${fw.name}`,
    ].join('\n');
  }

  return [
    `[${ts}] node=${fw.name} (${fw.ip}) vrf=${vrfId}`,
    `$ pfctl -t ${tableName} -T add ${vec.sourceIp}/32  # Origin: ${vec.originCity}, ${vec.originCode} (${vec.asn})`,
    `OK: Underlay source ${vec.sourceIp} added to ${tableName} · Rule ${vec.matchedRuleId} enforced`,
  ].join('\n');
}

type PacketFieldId =
  | 'outer_eth'
  | 'outer_ip'
  | 'outer_udp'
  | 'vxlan_hdr'
  | 'geneve_base'
  | 'geneve_tlv'
  | 'inner_frame';

interface PacketFieldSpec {
  id: PacketFieldId;
  protocol: 'BOTH' | 'VXLAN' | 'GENEVE';
  label: string;
  sizeBytes: string;
  offset: string;
  summary: string;
  firewallCheck: string;
}

const PACKET_FIELDS: Record<PacketFieldId, PacketFieldSpec> = {
  outer_eth: {
    id: 'outer_eth',
    protocol: 'BOTH',
    label: 'Outer Ethernet Header',
    sizeBytes: '14 B',
    offset: 'Bytes 0–13',
    summary: 'Underlay L2 frame carrying remote VTEP/TEP MAC to local spine/leaf router interface.',
    firewallCheck: 'Validates IEEE 802.1Q underlay VLAN & anti-MAC-spoof binding on hardware NIC.',
  },
  outer_ip: {
    id: 'outer_ip',
    protocol: 'BOTH',
    label: 'Outer IPv4 / IPv6 Header',
    sizeBytes: '20 B',
    offset: 'Bytes 14–33',
    summary: 'Routable underlay transport IP carrying Geo-IP source or remote hypervisor VTEP address.',
    firewallCheck: 'Geo-IP ASN reputation lookup + strict VTEP peer allowlist + uRPF verification before decap.',
  },
  outer_udp: {
    id: 'outer_udp',
    protocol: 'BOTH',
    label: 'Outer UDP Header (4789 / 6081)',
    sizeBytes: '8 B',
    offset: 'Bytes 34–41',
    summary: 'Ephemeral source port (5-tuple hash for ECMP load balancing) + destination port 4789 (VXLAN) or 6081 (GENEVE).',
    firewallCheck: 'Enforces ECMP entropy bounds, optional UDP checksum validation, and port-to-parser dispatch.',
  },
  vxlan_hdr: {
    id: 'vxlan_hdr',
    protocol: 'VXLAN',
    label: 'VXLAN Header (RFC 7348)',
    sizeBytes: '8 B (Fixed)',
    offset: 'Bytes 42–49',
    summary: 'Fixed 8-byte header: 8-bit Flags (I-bit=1 valid VNI), 24-bit Reserved, 24-bit VNI (16M segments), 8-bit Reserved.',
    firewallCheck: 'Drops frames with I-bit=0, non-zero reserved bits, or unauthorized tenant VNI-to-VRF mapping.',
  },
  geneve_base: {
    id: 'geneve_base',
    protocol: 'GENEVE',
    label: 'GENEVE Base Header (RFC 8926)',
    sizeBytes: '8 B (Base)',
    offset: 'Bytes 42–49',
    summary: '2-bit Ver (0), 6-bit Opt Len (in 4-byte multiples), O (OAM) & C (Critical) flags, 16-bit Protocol Type (0x6558 TEB), 24-bit VNI.',
    firewallCheck: 'Verifies Ver=0, bounds-checks Opt Len against packet length, and binds 24-bit VNI to tenant VRF.',
  },
  geneve_tlv: {
    id: 'geneve_tlv',
    protocol: 'GENEVE',
    label: 'GENEVE Variable-Length TLV Options',
    sizeBytes: '0–252 B (4n)',
    offset: 'Bytes 50+',
    summary: 'Extensible Type-Length-Value metadata carrying NSX/OVN Security Tags, SPIFFE SVIDs, telemetry & zero-trust posture.',
    firewallCheck: 'Mandatory RFC 8926 C-bit enforcement: drops packet immediately if any unknown Critical TLV option is present.',
  },
  inner_frame: {
    id: 'inner_frame',
    protocol: 'BOTH',
    label: 'Inner L2 Ethernet + L3/L4 Payload',
    sizeBytes: '≤ 1450 B (VXLAN) / ≤ 1420 B (GENEVE)',
    offset: 'Post-Decap',
    summary: 'Original tenant workload Ethernet frame, private RFC 1918 IPv4/IPv6 headers, and TCP/UDP/ICS application payload.',
    firewallCheck: 'Full stateful L4/L7 inspection, Zero-Trust IT↔DMZ↔OT microsegmentation, and MSS clamping.',
  },
};

type PipelineStageId = 'origin' | 'underlay' | 'decap' | 'policy' | 'egress';

export const FirewallGeoOverlayIntelPanel: React.FC<FirewallGeoOverlayIntelPanelProps> = ({
  activeFw,
  activeRecord,
  securityZoneFilter = 'ALL',
  onBlockOriginIp,
  onEmitCliOutput,
}) => {
  const [panelView, setPanelView] = useState<'split' | 'map' | 'architecture'>('split');
  const [encapFilter, setEncapFilter] = useState<'ALL' | OverlayEncapsulation>('ALL');
  const [actionFilter, setActionFilter] = useState<'ALL' | ThreatVectorAction>('ALL');
  const [selectedVectorId, setSelectedVectorId] = useState<string | null>(null);
  const [hoveredVectorId, setHoveredVectorId] = useState<string | null>(null);
  const [blockedOverrides, setBlockedOverrides] = useState<Record<string, boolean>>({});
  const [activePipelineStage, setActivePipelineStage] = useState<PipelineStageId>('decap');
  const [selectedPacketField, setSelectedPacketField] = useState<PacketFieldId>('geneve_tlv');
  const [zoomTransform, setZoomTransform] = useState<{ x: number; y: number; k: number }>({
    x: 0,
    y: 0,
    k: 1,
  });

  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const nodeGeo = useMemo(
    () => resolveNodeCoordinates(activeFw.location, activeRecord?.region),
    [activeFw.location, activeRecord?.region]
  );

  const baseVectors = useMemo(
    () => buildNodeThreatVectors(activeFw, activeRecord, nodeGeo.coords),
    [activeFw, activeRecord, nodeGeo.coords]
  );

  const vectors = useMemo(
    () =>
      baseVectors.map((vec) =>
        blockedOverrides[vec.id] ? { ...vec, action: 'BLOCKED' as ThreatVectorAction } : vec
      ),
    [baseVectors, blockedOverrides]
  );

  const filteredVectors = useMemo(() => {
    const expectedTargetZone: TargetSubnetBucket | null =
      securityZoneFilter === 'IT_CAMPUS'
        ? 'IT Campus'
        : securityZoneFilter === 'DMZ'
          ? 'DMZ'
          : securityZoneFilter === 'OT_SUBNETS'
            ? 'OT Subnets'
            : null;
    return vectors.filter((v) => {
      if (expectedTargetZone && v.targetZone !== expectedTargetZone) return false;
      if (encapFilter !== 'ALL' && v.encapsulation !== encapFilter) return false;
      if (actionFilter !== 'ALL' && v.action !== actionFilter) return false;
      return true;
    });
  }, [vectors, securityZoneFilter, encapFilter, actionFilter]);

  const selectedVector = useMemo(() => {
    if (selectedVectorId) {
      const exact = filteredVectors.find((v) => v.id === selectedVectorId);
      if (exact) return exact;
    }
    return filteredVectors[0] ?? vectors[0];
  }, [selectedVectorId, filteredVectors, vectors]);

  const encapCounts = useMemo(() => {
    let vxlan = 0;
    let geneve = 0;
    let underlay = 0;
    let blocked = 0;
    let totalPps = 0;
    for (const v of vectors) {
      if (v.encapsulation === 'VXLAN') vxlan++;
      else if (v.encapsulation === 'GENEVE') geneve++;
      else underlay++;
      if (v.action === 'BLOCKED') blocked++;
      totalPps += v.pps;
    }
    return { vxlan, geneve, underlay, blocked, totalPps };
  }, [vectors]);

  // Keep selected packet field aligned with selected vector's encapsulation when switching
  useEffect(() => {
    if (!selectedVector) return;
    if (selectedVector.encapsulation === 'VXLAN' && (selectedPacketField === 'geneve_base' || selectedPacketField === 'geneve_tlv')) {
      setSelectedPacketField('vxlan_hdr');
    } else if (selectedVector.encapsulation === 'GENEVE' && selectedPacketField === 'vxlan_hdr') {
      setSelectedPacketField('geneve_tlv');
    }
  }, [selectedVector, selectedPacketField]);

  // D3 Natural Earth projection & precomputed cartographic paths
  const mapGeometry = useMemo(() => {
    const projection = d3
      .geoNaturalEarth1()
      .scale(142)
      .translate([MAP_WIDTH / 2, MAP_HEIGHT / 2 + 12]);
    const pathGen = d3.geoPath(projection);
    const graticulePath = pathGen(d3.geoGraticule10()) || '';
    const countries: { key: string | number; d: string }[] = (
      factualCountries?.features ?? []
    ).map((feat: any, idx: number) => ({
      key: feat.id ?? idx,
      d: pathGen(feat) || '',
    }));
    const bordersPath = pathGen(factualCountryBorders) || '';
    const targetPt = projection(nodeGeo.coords) || [MAP_WIDTH / 2, MAP_HEIGHT / 2];

    const arcs = filteredVectors.map((vec) => {
      const originPt = projection(vec.originCoords) || [0, 0];
      const interp = d3.geoInterpolate(vec.originCoords, nodeGeo.coords);
      const samples = 42;
      const linePts: [number, number][] = [];
      for (let i = 0; i <= samples; i++) {
        const pt = projection(interp(i / samples));
        if (pt && Number.isFinite(pt[0]) && Number.isFinite(pt[1])) {
          linePts.push(pt);
        }
      }
      // Split across antimeridian jumps so lines never streak horizontally across the map
      let pathD = '';
      for (let i = 0; i < linePts.length; i++) {
        const [x, y] = linePts[i];
        if (i === 0) {
          pathD += `M${x.toFixed(1)},${y.toFixed(1)}`;
        } else {
          const [px] = linePts[i - 1];
          const cmd = Math.abs(x - px) > MAP_WIDTH * 0.45 ? 'M' : 'L';
          pathD += `${cmd}${x.toFixed(1)},${y.toFixed(1)}`;
        }
      }
      const midPt = linePts[Math.floor(linePts.length / 2)] || originPt;
      return {
        vec,
        originPt,
        midPt,
        pathD,
      };
    });

    return {
      graticulePath,
      countries,
      bordersPath,
      targetPt,
      arcs,
    };
  }, [filteredVectors, nodeGeo.coords]);

  // Attach interactive D3 zoom & pan behavior
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 4.5])
      .translateExtent([
        [-80, -40],
        [MAP_WIDTH + 80, MAP_HEIGHT + 40],
      ])
      .on('zoom', (event) => {
        setZoomTransform({
          x: event.transform.x,
          y: event.transform.y,
          k: event.transform.k,
        });
      });

    zoomBehaviorRef.current = zoom;
    const sel = d3.select(svgEl);
    sel.call(zoom);

    return () => {
      sel.on('.zoom', null);
    };
  }, [panelView]);

  const handleZoomStep = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(220)
      .call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleZoomReset = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(240)
      .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const handleBlockSelectedVector = (vec: FirewallGeoThreatVector) => {
    const vrfId = activeRecord?.vrfId ?? 'VRF-1010';
    const cli = buildKernelBlockCommand(activeFw, vec, vrfId);
    setBlockedOverrides((prev) => ({ ...prev, [vec.id]: true }));
    onBlockOriginIp(activeFw.id, vec.sourceIp, cli);
  };

  const handleInspectEncapCli = (vec: FirewallGeoThreatVector) => {
    const vrfId = activeRecord?.vrfId ?? 'VRF-1010';
    const ts = new Date().toISOString();
    const lines =
      vec.encapsulation === 'VXLAN'
        ? [
            `[${ts}] overlay-inspect node=${activeFw.name} (${activeFw.ip}) vrf=${vrfId}`,
            `$ ip -d link show type vxlan | grep -A3 "id ${vec.vni}"`,
            `  vxlan id ${vec.vni} local ${vec.vtepDestIp} remote ${vec.vtepSourceIp} dstport 4789 ttl 64 nolearning`,
            `  RX: ${vec.pps.toLocaleString()} pps (${vec.bandwidthMbps} Mbps) · Inner: ${vec.innerProto} · Verdict: ${vec.action}`,
          ]
        : vec.encapsulation === 'GENEVE'
          ? [
              `[${ts}] overlay-inspect node=${activeFw.name} (${activeFw.ip}) vrf=${vrfId}`,
              `$ ovs-appctl tnl/ports/show && ip -d link show type geneve`,
              `  geneve id ${vec.vni} remote ${vec.vtepSourceIp} dstport 6081 ttl 64 df set`,
              ...vec.geneveTlvs.map(
                (t) =>
                  `  TLV [class=${t.optClass} type=${t.type} C=${t.critical ? 1 : 0} len=${t.lengthBytes}B] ${t.label} => ${t.value}`
              ),
              `  Verdict: ${vec.action} (Rule ${vec.matchedRuleId} · Overhead ${vec.mtuOverheadBytes}B)`,
            ]
          : [
              `[${ts}] underlay-inspect node=${activeFw.name} (${activeFw.ip}) vrf=${vrfId}`,
              `$ tcpdump -nn -c 3 "src host ${vec.sourceIp}"`,
              `  Direct L3 Underlay from ${vec.originCity}, ${vec.originCode} (${vec.asn}) -> ${activeFw.ip}`,
              `  Inner: ${vec.innerProto} · ${vec.pps.toLocaleString()} pps · Verdict: ${vec.action}`,
            ];
    onEmitCliOutput(lines.join('\n'));
  };

  const hoveredVector = hoveredVectorId
    ? filteredVectors.find((v) => v.id === hoveredVectorId) ?? null
    : null;

  const activeFieldSpec = PACKET_FIELDS[selectedPacketField];

  const encapStroke = (encap: OverlayEncapsulation, isBlocked: boolean) => {
    if (encap === 'VXLAN') return isBlocked ? '#22d3ee' : '#38bdf8';
    if (encap === 'GENEVE') return isBlocked ? '#a78bfa' : '#c084fc';
    return isBlocked ? '#fb7185' : '#f59e0b';
  };

  const showMap = panelView === 'split' || panelView === 'map';
  const showArch = panelView === 'split' || panelView === 'architecture';

  return (
    <section
      aria-label="Geo-IP Threat Origin Map and VXLAN/GENEVE Overlay Architecture"
      className="fw-geo-overlay-panel bg-slate-950/75 border border-slate-800 rounded-xl p-4 space-y-4"
    >
      {/* Header & View Switcher */}
      <div className="flex flex-col md:flex-row md:items-start justify-between gap-3 pb-3 border-b border-slate-800/90">
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
            <h3 className="text-sm font-bold text-slate-100">
              Geo-IP Threat Vector Trajectories &amp; VXLAN / GENEVE Overlay Architecture
            </h3>
          </div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono text-slate-400 tabular-nums">
            <span>Target: {nodeGeo.label}</span>
            <span aria-hidden="true">·</span>
            <span>
              {activeRecord
                ? `${activeRecord.vrfId} / VNI ${activeRecord.vni}`
                : 'VRF-1010 / VNI 10100'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300">VXLAN UDP/4789 ({encapCounts.vxlan})</span>
            <span aria-hidden="true">·</span>
            <span className="text-violet-300">GENEVE UDP/6081 ({encapCounts.geneve})</span>
            <span aria-hidden="true">·</span>
            <span className="text-rose-300">
              {encapCounts.blocked}/{vectors.length} Mitigated · {encapCounts.totalPps.toLocaleString()} pps
            </span>
          </div>
        </div>

        {/* View Mode Segmented Control */}
        <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-900 border border-slate-800 shrink-0 self-start">
          {(
            [
              { id: 'split', label: 'Split View' },
              { id: 'map', label: 'D3 Geo-IP Map' },
              { id: 'architecture', label: 'VXLAN & GENEVE Arch' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setPanelView(tab.id)}
              className={`px-2.5 py-1 text-[11px] font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                panelView === tab.id
                  ? 'bg-slate-800 text-cyan-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Interactive Encapsulation & Action Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by encapsulation">
          {(
            [
              { id: 'ALL', label: `All Vectors (${vectors.length})` },
              { id: 'VXLAN', label: `VXLAN · UDP/4789 (${encapCounts.vxlan})` },
              { id: 'GENEVE', label: `GENEVE · UDP/6081 (${encapCounts.geneve})` },
              { id: 'UNDERLAY', label: `Direct Underlay (${encapCounts.underlay})` },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setEncapFilter(opt.id)}
              className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                encapFilter === opt.id
                  ? opt.id === 'VXLAN'
                    ? 'bg-cyan-950/80 text-cyan-200 border-cyan-500/70'
                    : opt.id === 'GENEVE'
                      ? 'bg-violet-950/80 text-violet-200 border-violet-500/70'
                      : opt.id === 'UNDERLAY'
                        ? 'bg-rose-950/80 text-rose-200 border-rose-500/70'
                        : 'bg-slate-800 text-slate-100 border-slate-600'
                  : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5">
          {(
            [
              { id: 'ALL', label: 'All Actions' },
              { id: 'BLOCKED', label: 'Blocked' },
              { id: 'INSPECTED', label: 'Inspected' },
            ] as const
          ).map((act) => (
            <button
              key={act.id}
              type="button"
              onClick={() => setActionFilter(act.id)}
              className={`px-2 py-1 rounded-md text-[11px] font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                actionFilter === act.id
                  ? 'bg-slate-800 text-cyan-300 border-cyan-700/70'
                  : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              {act.label}
            </button>
          ))}
        </div>
      </div>

      {/* SECTION 1: INTERACTIVE D3 GEO-IP ORIGIN MAP */}
      {showMap && (
        <div className="space-y-3">
          <div className="fw-geo-map-frame relative rounded-lg border border-slate-800 bg-slate-950 overflow-hidden">
            {/* Map Top Overlay Controls */}
            <div className="absolute top-2.5 left-3 right-3 z-10 flex items-center justify-between gap-2 pointer-events-none">
              <div className="pointer-events-auto flex flex-wrap items-center gap-x-3 gap-y-1 px-2.5 py-1 rounded-md bg-slate-950/90 border border-slate-800/90 text-[10px] font-mono text-slate-300">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-0.5 bg-cyan-400 inline-block" />
                  VXLAN (4789)
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-0.5 border-t-2 border-dashed border-violet-400 inline-block" />
                  GENEVE (6081)
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-0.5 border-t-2 border-dotted border-rose-400 inline-block" />
                  Underlay L3
                </span>
                <span className="inline-flex items-center gap-1.5 text-emerald-300">
                  <Compass className="w-3 h-3" />
                  Target Node
                </span>
              </div>

              <div className="pointer-events-auto inline-flex items-center gap-1 bg-slate-950/90 border border-slate-800 rounded-md p-0.5">
                <button
                  type="button"
                  onClick={() => handleZoomStep(1.4)}
                  className="p-1 text-slate-300 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors cursor-pointer"
                  title="Zoom in Geo-IP map"
                  aria-label="Zoom in Geo-IP map"
                >
                  <ZoomIn className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => handleZoomStep(0.72)}
                  className="p-1 text-slate-300 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors cursor-pointer"
                  title="Zoom out Geo-IP map"
                  aria-label="Zoom out Geo-IP map"
                >
                  <ZoomOut className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={handleZoomReset}
                  className="p-1 text-slate-300 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors cursor-pointer"
                  title="Reset map zoom and pan"
                  aria-label="Reset map zoom and pan"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                </button>
                <span className="px-1.5 text-[10px] font-mono text-slate-400 tabular-nums">
                  {zoomTransform.k.toFixed(1)}×
                </span>
              </div>
            </div>

            {/* D3 SVG Cartography Viewport */}
            <svg
              ref={svgRef}
              viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
              className="w-full h-[270px] sm:h-[310px] block select-none cursor-grab active:cursor-grabbing"
              role="img"
              aria-label={`Interactive D3 Geo-IP threat trajectory map targeting ${activeFw.name}`}
            >
              <defs>
                <radialGradient id={`fw-target-halo-${activeFw.id}`} cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#10b981" stopOpacity="0.55" />
                  <stop offset="65%" stopColor="#06b6d4" stopOpacity="0.18" />
                  <stop offset="100%" stopColor="#06b6d4" stopOpacity="0" />
                </radialGradient>
                <filter id={`fw-arc-glow-${activeFw.id}`} x="-20%" y="-20%" width="140%" height="140%">
                  <feGaussianBlur stdDeviation="1.8" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <g
                transform={`translate(${zoomTransform.x}, ${zoomTransform.y}) scale(${zoomTransform.k})`}
              >
                {/* Graticule Lat/Lng Grid */}
                <path
                  d={mapGeometry.graticulePath}
                  fill="none"
                  className="fw-geo-graticule"
                  stroke="#1e293b"
                  strokeWidth={0.55 / zoomTransform.k}
                  strokeOpacity={0.7}
                />

                {/* Sovereign Countries (Natural Earth 110m) */}
                <g>
                  {mapGeometry.countries.map((c) => (
                    <path
                      key={c.key}
                      d={c.d}
                      className="fw-geo-land"
                      fill="#132036"
                      stroke="#1e293b"
                      strokeWidth={0.5 / zoomTransform.k}
                    />
                  ))}
                </g>

                {/* Shared Country Borders */}
                <path
                  d={mapGeometry.bordersPath}
                  fill="none"
                  className="fw-geo-border"
                  stroke="#334155"
                  strokeWidth={0.45 / zoomTransform.k}
                  strokeOpacity={0.65}
                />

                {/* Geodesic Threat Trajectories */}
                {mapGeometry.arcs.map(({ vec, originPt, pathD }) => {
                  const isSelected = selectedVector?.id === vec.id;
                  const isHovered = hoveredVectorId === vec.id;
                  const color = encapStroke(vec.encapsulation, vec.action === 'BLOCKED');
                  const dashArray =
                    vec.encapsulation === 'VXLAN'
                      ? '8 4'
                      : vec.encapsulation === 'GENEVE'
                        ? '12 5 3 5'
                        : '3 4';

                  return (
                    <g
                      key={vec.id}
                      onClick={() => setSelectedVectorId(vec.id)}
                      onMouseEnter={() => setHoveredVectorId(vec.id)}
                      onMouseLeave={() => setHoveredVectorId(null)}
                      className="cursor-pointer"
                    >
                      {/* Invisible wide hit-area for effortless clicking */}
                      <path
                        d={pathD}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={12 / zoomTransform.k}
                      />

                      {/* Static faint geodesic underlay track */}
                      <path
                        d={pathD}
                        fill="none"
                        stroke={color}
                        strokeOpacity={isSelected || isHovered ? 0.42 : 0.16}
                        strokeWidth={(isSelected ? 2.6 : 1.5) / zoomTransform.k}
                      />

                      {/* Animated flowing trajectory arc */}
                      <path
                        d={pathD}
                        fill="none"
                        stroke={color}
                        strokeOpacity={isSelected || isHovered ? 1 : 0.78}
                        strokeWidth={(isSelected || isHovered ? 2.4 : 1.35) / zoomTransform.k}
                        strokeDasharray={dashArray}
                        strokeLinecap="round"
                        filter={isSelected ? `url(#fw-arc-glow-${activeFw.id})` : undefined}
                        className="fw-geo-arc-flow"
                      />

                      {/* Encapsulation-specific Origin Node Glyph */}
                      <g transform={`translate(${originPt[0]}, ${originPt[1]})`}>
                        {isSelected && (
                          <circle
                            r={10 / zoomTransform.k}
                            fill="none"
                            stroke={color}
                            strokeWidth={1.3 / zoomTransform.k}
                            strokeOpacity={0.7}
                            className="fw-geo-origin-pulse"
                          />
                        )}
                        {vec.encapsulation === 'VXLAN' ? (
                          <rect
                            x={-4 / zoomTransform.k}
                            y={-4 / zoomTransform.k}
                            width={8 / zoomTransform.k}
                            height={8 / zoomTransform.k}
                            rx={1.5 / zoomTransform.k}
                            fill={color}
                            stroke="#020617"
                            strokeWidth={1.1 / zoomTransform.k}
                          />
                        ) : vec.encapsulation === 'GENEVE' ? (
                          <polygon
                            points={`0,${-5.2 / zoomTransform.k} ${5.2 / zoomTransform.k},0 0,${5.2 / zoomTransform.k} ${-5.2 / zoomTransform.k},0`}
                            fill={color}
                            stroke="#020617"
                            strokeWidth={1.1 / zoomTransform.k}
                          />
                        ) : (
                          <circle
                            r={4.2 / zoomTransform.k}
                            fill={color}
                            stroke="#020617"
                            strokeWidth={1.1 / zoomTransform.k}
                          />
                        )}
                        <text
                          x={7 / zoomTransform.k}
                          y={3 / zoomTransform.k}
                          fontSize={9.5 / zoomTransform.k}
                          fontFamily="monospace"
                          fontWeight={isSelected ? 700 : 500}
                          className="fw-geo-label"
                          fill={isSelected ? '#f8fafc' : '#cbd5e1'}
                        >
                          {vec.originCode} · {vec.encapsulation === 'UNDERLAY' ? 'L3' : vec.encapsulation}
                        </text>
                      </g>
                    </g>
                  );
                })}

                {/* Active Firewall Target Beacon */}
                <g transform={`translate(${mapGeometry.targetPt[0]}, ${mapGeometry.targetPt[1]})`}>
                  <circle
                    r={18 / zoomTransform.k}
                    fill={`url(#fw-target-halo-${activeFw.id})`}
                  />
                  <circle
                    r={9 / zoomTransform.k}
                    fill="none"
                    stroke="#34d399"
                    strokeWidth={1.3 / zoomTransform.k}
                    strokeDasharray="3 2"
                  />
                  <circle
                    r={4.5 / zoomTransform.k}
                    fill="#10b981"
                    stroke="#020617"
                    strokeWidth={1.4 / zoomTransform.k}
                  />
                  <text
                    x={9 / zoomTransform.k}
                    y={-7 / zoomTransform.k}
                    fontSize={10 / zoomTransform.k}
                    fontFamily="monospace"
                    fontWeight={700}
                    fill="#34d399"
                  >
                    {activeFw.name}
                  </text>
                </g>
              </g>
            </svg>

            {/* Hover Telemetry Strip inside Map Footer */}
            <div className="px-3 py-1.5 bg-slate-900/95 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
              {hoveredVector ? (
                <>
                  <span className="text-slate-200 font-semibold">
                    {hoveredVector.originCity}, {hoveredVector.originCountry} ({hoveredVector.sourceIp} · {hoveredVector.asn})
                  </span>
                  <span className="text-slate-400 tabular-nums">
                    {hoveredVector.encapsulation}
                    {hoveredVector.outerUdpPort ? ` UDP/${hoveredVector.outerUdpPort}` : ' L3'}
                    {hoveredVector.vni ? ` · VNI ${hoveredVector.vni}` : ''} · {hoveredVector.distanceKm.toLocaleString()} km · {hoveredVector.pps.toLocaleString()} pps
                  </span>
                </>
              ) : (
                <>
                  <span className="text-slate-400">
                    Click any origin node or geodesic arc to inspect VXLAN/GENEVE tunnel headers and trigger kernel quarantine.
                  </span>
                  <span className="text-slate-500 tabular-nums">
                    Scroll to zoom · Drag to pan · Natural Earth 110m
                  </span>
                </>
              )}
            </div>
          </div>

          {/* Selected Trajectory Telemetry & Action Bar + Compact Vector Selector */}
          {selectedVector && (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-3">
              {/* Selected Vector Deep Inspector */}
              <div className="xl:col-span-7 bg-slate-900/90 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-xs font-bold text-slate-100">
                        {selectedVector.threatClass}
                      </span>
                      <span className="text-[11px] font-mono text-slate-400">
                        {selectedVector.originCity}, {selectedVector.originCode} → {selectedVector.targetZone}
                      </span>
                    </div>
                    <p className="text-[11px] font-mono text-slate-400 mt-0.5 tabular-nums">
                      Src {selectedVector.sourceIp} · {selectedVector.asn} ({selectedVector.asnOrg}) · {selectedVector.distanceKm.toLocaleString()} km geodesic
                    </p>
                  </div>

                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase whitespace-nowrap ${
                      selectedVector.action === 'BLOCKED'
                        ? 'bg-emerald-950/75 text-emerald-300 border-emerald-700/70'
                        : 'bg-amber-950/75 text-amber-300 border-amber-700/70'
                    }`}
                  >
                    {selectedVector.action === 'BLOCKED' ? (
                      <ShieldCheck className="w-3 h-3" />
                    ) : (
                      <ShieldAlert className="w-3 h-3" />
                    )}
                    {selectedVector.action} · {selectedVector.matchedRuleId}
                  </span>
                </div>

                {/* Encapsulation Metrics Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-[11px] font-mono tabular-nums">
                  <div className="bg-slate-950/90 border border-slate-800/90 rounded-md px-2.5 py-1.5">
                    <div className="text-[10px] text-slate-500">Encapsulation</div>
                    <div
                      className={`font-bold ${
                        selectedVector.encapsulation === 'VXLAN'
                          ? 'text-cyan-300'
                          : selectedVector.encapsulation === 'GENEVE'
                            ? 'text-violet-300'
                            : 'text-rose-300'
                      }`}
                    >
                      {selectedVector.encapsulation}
                      {selectedVector.outerUdpPort ? ` :${selectedVector.outerUdpPort}` : ''}
                    </div>
                  </div>
                  <div className="bg-slate-950/90 border border-slate-800/90 rounded-md px-2.5 py-1.5">
                    <div className="text-[10px] text-slate-500">24-bit VNI</div>
                    <div className="font-bold text-slate-100">
                      {selectedVector.vni ? `VNI ${selectedVector.vni}` : 'Native L3'}
                    </div>
                  </div>
                  <div className="bg-slate-950/90 border border-slate-800/90 rounded-md px-2.5 py-1.5">
                    <div className="text-[10px] text-slate-500">Flow Rate</div>
                    <div className="font-bold text-slate-100">
                      {selectedVector.pps.toLocaleString()} pps
                    </div>
                  </div>
                  <div className="bg-slate-950/90 border border-slate-800/90 rounded-md px-2.5 py-1.5">
                    <div className="text-[10px] text-slate-500">Header Overhead</div>
                    <div className="font-bold text-slate-100">
                      {selectedVector.mtuOverheadBytes > 0
                        ? `+${selectedVector.mtuOverheadBytes} B`
                        : '0 B (Raw)'}
                    </div>
                  </div>
                </div>

                {/* GENEVE Variable TLV Options (if GENEVE) or VTEP Peering Info (if VXLAN) */}
                {selectedVector.encapsulation === 'GENEVE' && selectedVector.geneveTlvs.length > 0 && (
                  <div className="bg-slate-950/90 border border-violet-800/50 rounded-md p-2.5 space-y-1.5">
                    <div className="text-[10px] font-mono font-semibold text-violet-300">
                      Decoded GENEVE RFC 8926 Variable TLV Options ({selectedVector.geneveTlvs.length})
                    </div>
                    <div className="space-y-1">
                      {selectedVector.geneveTlvs.map((tlv, i) => (
                        <div
                          key={i}
                          className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono"
                        >
                          <span className="text-slate-300">
                            Class {tlv.optClass} · Type {tlv.type}
                            {tlv.critical ? ' [C-Bit Critical]' : ''} · {tlv.label}
                          </span>
                          <span className="text-violet-200 font-semibold">{tlv.value}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {selectedVector.encapsulation === 'VXLAN' && (
                  <div className="bg-slate-950/90 border border-cyan-800/50 rounded-md p-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-cyan-200">
                      VTEP Tunnel: {selectedVector.vtepSourceIp} → {selectedVector.vtepDestIp} (UDP/4789 · Flags 0x08 I-Bit)
                    </span>
                    <span className="text-slate-400">Inner: {selectedVector.innerProto}</span>
                  </div>
                )}

                {selectedVector.encapsulation === 'UNDERLAY' && (
                  <div className="bg-slate-950/90 border border-rose-800/50 rounded-md p-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-rose-200">
                      Direct Underlay L3 Ingress: {selectedVector.sourceIp} → {activeFw.ip}
                    </span>
                    <span className="text-slate-400">Payload: {selectedVector.innerProto}</span>
                  </div>
                )}

                {/* Action Buttons */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => handleBlockSelectedVector(selectedVector)}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    {blockedOverrides[selectedVector.id]
                      ? 'Re-Enforce Origin & Tunnel Drop'
                      : 'Block Origin IP & Drop Tunnel'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleInspectEncapCli(selectedVector)}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                    Inspect Kernel Tunnel State
                  </button>
                </div>
              </div>

              {/* Active Geo-IP Vector List */}
              <div className="xl:col-span-5 bg-slate-900/90 border border-slate-800 rounded-lg p-2.5 flex flex-col">
                <div className="flex items-center justify-between px-1 pb-2 border-b border-slate-800/90 text-[11px] font-semibold text-slate-300">
                  <span>Active Threat Trajectories ({filteredVectors.length})</span>
                  <span className="font-mono text-[10px] text-slate-500">Click to Focus</span>
                </div>
                <div className="divide-y divide-slate-800/70 max-h-[218px] overflow-y-auto mt-1">
                  {filteredVectors.map((vec) => {
                    const active = selectedVector?.id === vec.id;
                    return (
                      <button
                        key={vec.id}
                        type="button"
                        onClick={() => setSelectedVectorId(vec.id)}
                        className={`w-full text-left px-2 py-2 flex items-center justify-between gap-2 transition-colors rounded cursor-pointer ${
                          active
                            ? 'bg-slate-800/90 text-slate-100'
                            : 'hover:bg-slate-800/45 text-slate-300'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 text-xs font-semibold truncate">
                            <span className="truncate">
                              {vec.originCity}, {vec.originCode}
                            </span>
                            <span
                              className={`text-[10px] font-mono font-bold ${
                                vec.encapsulation === 'VXLAN'
                                  ? 'text-cyan-300'
                                  : vec.encapsulation === 'GENEVE'
                                    ? 'text-violet-300'
                                    : 'text-rose-300'
                              }`}
                            >
                              {vec.encapsulation}
                            </span>
                          </div>
                          <div className="text-[10px] font-mono text-slate-400 truncate tabular-nums">
                            {vec.sourceIp} · {vec.vni ? `VNI ${vec.vni}` : vec.asn} · {vec.targetZone}
                          </div>
                        </div>
                        <div className="text-right shrink-0 font-mono tabular-nums">
                          <div className="text-[11px] font-bold text-slate-200">
                            {vec.pps.toLocaleString()} pps
                          </div>
                          <div
                            className={`text-[10px] ${
                              vec.action === 'BLOCKED' ? 'text-emerald-400' : 'text-amber-400'
                            }`}
                          >
                            {vec.action}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                  {filteredVectors.length === 0 && (
                    <div className="py-8 text-center text-xs text-slate-400">
                      No threat vectors match the active encapsulation and action filters.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SECTION 2: VXLAN & GENEVE OVERLAY ARCHITECTURE DIAGRAMS */}
      {showArch && (
        <div className="space-y-4 pt-1">
          {/* Diagram A: End-to-End Multi-Tenant Overlay Inspection Pipeline */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-lg p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Network className="w-4 h-4 text-cyan-400" />
                <h4 className="text-xs font-bold text-slate-100">
                  Architecture Diagram 1 — End-to-End VXLAN / GENEVE Firewall Decapsulation &amp; Zero-Trust Pipeline
                </h4>
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                Active Trace: {selectedVector?.encapsulation ?? 'GENEVE'} ·{' '}
                {selectedVector?.vni ? `VNI ${selectedVector.vni}` : 'Native L3'} →{' '}
                {selectedVector?.action ?? 'BLOCKED'}
              </span>
            </div>

            {/* Interactive SVG Data-Plane Architecture Diagram */}
            <div className="overflow-x-auto">
              <svg
                viewBox="0 0 820 190"
                className="w-full min-w-[640px] h-[186px] block select-none"
                role="img"
                aria-label="Interactive VXLAN and GENEVE overlay firewall decapsulation architecture diagram"
              >
                <defs>
                  <marker
                    id={`arch-arrow-cyan-${activeFw.id}`}
                    markerWidth="8"
                    markerHeight="8"
                    refX="6"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M0,0 L0,6 L7,3 z" fill="#22d3ee" />
                  </marker>
                  <marker
                    id={`arch-arrow-violet-${activeFw.id}`}
                    markerWidth="8"
                    markerHeight="8"
                    refX="6"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M0,0 L0,6 L7,3 z" fill="#a78bfa" />
                  </marker>
                  <marker
                    id={`arch-arrow-rose-${activeFw.id}`}
                    markerWidth="8"
                    markerHeight="8"
                    refX="6"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M0,0 L0,6 L7,3 z" fill="#fb7185" />
                  </marker>
                  <marker
                    id={`arch-arrow-emerald-${activeFw.id}`}
                    markerWidth="8"
                    markerHeight="8"
                    refX="6"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M0,0 L0,6 L7,3 z" fill="#34d399" />
                  </marker>
                </defs>

                {/* Underlay / Overlay Fabric Backdrop Lanes */}
                <rect
                  x="8"
                  y="10"
                  width="326"
                  height="170"
                  rx="8"
                  fill="#0b1324"
                  stroke="#1e293b"
                  strokeDasharray="4 3"
                />
                <text x="18" y="26" fontSize="9.5" fontFamily="monospace" fill="#64748b" fontWeight="700">
                  UNDERLAY TRANSPORT FABRIC (L3 IP / ECMP)
                </text>

                <rect
                  x="344"
                  y="10"
                  width="468"
                  height="170"
                  rx="8"
                  fill="#0d172a"
                  stroke="#1e293b"
                  strokeDasharray="4 3"
                />
                <text x="354" y="26" fontSize="9.5" fontFamily="monospace" fill="#64748b" fontWeight="700">
                  OVERLAY DECAP · MULTI-TENANT VRF · ZERO-TRUST ENFORCEMENT ({activeFw.type})
                </text>

                {/* Connecting Flow Arrows */}
                {(() => {
                  const activeEncap = selectedVector?.encapsulation ?? 'GENEVE';
                  const isBlocked = (selectedVector?.action ?? 'BLOCKED') === 'BLOCKED';
                  const primaryStroke =
                    activeEncap === 'VXLAN'
                      ? '#22d3ee'
                      : activeEncap === 'GENEVE'
                        ? '#a78bfa'
                        : '#fb7185';
                  const primaryMarker =
                    activeEncap === 'VXLAN'
                      ? `url(#arch-arrow-cyan-${activeFw.id})`
                      : activeEncap === 'GENEVE'
                        ? `url(#arch-arrow-violet-${activeFw.id})`
                        : `url(#arch-arrow-rose-${activeFw.id})`;

                  return (
                    <>
                      {/* 1 -> 2 */}
                      <line
                        x1="152"
                        y1="92"
                        x2="180"
                        y2="92"
                        stroke={primaryStroke}
                        strokeWidth="2"
                        strokeDasharray="6 3"
                        className="fw-geo-arc-flow"
                        markerEnd={primaryMarker}
                      />
                      {/* 2 -> 3 */}
                      <line
                        x1="322"
                        y1="92"
                        x2="354"
                        y2="92"
                        stroke={primaryStroke}
                        strokeWidth="2"
                        strokeDasharray="6 3"
                        className="fw-geo-arc-flow"
                        markerEnd={primaryMarker}
                      />
                      {/* 3 -> 4 */}
                      <line
                        x1="496"
                        y1="92"
                        x2="524"
                        y2="92"
                        stroke={primaryStroke}
                        strokeWidth="2"
                        strokeDasharray="6 3"
                        className="fw-geo-arc-flow"
                        markerEnd={primaryMarker}
                      />
                      {/* 4 -> 5A (Forward to Target Subnet) */}
                      <path
                        d="M666,76 L690,76 L690,62 L700,62"
                        fill="none"
                        stroke={isBlocked ? '#334155' : '#34d399'}
                        strokeWidth={isBlocked ? 1.4 : 2.2}
                        markerEnd={isBlocked ? undefined : `url(#arch-arrow-emerald-${activeFw.id})`}
                      />
                      {/* 4 -> 5B (Blackhole / Kernel Drop) */}
                      <path
                        d="M666,108 L690,108 L690,132 L700,132"
                        fill="none"
                        stroke={isBlocked ? '#fb7185' : '#334155'}
                        strokeWidth={isBlocked ? 2.2 : 1.4}
                        strokeDasharray={isBlocked ? '5 3' : undefined}
                        className={isBlocked ? 'fw-geo-arc-flow' : undefined}
                        markerEnd={isBlocked ? `url(#arch-arrow-rose-${activeFw.id})` : undefined}
                      />
                    </>
                  );
                })()}

                {/* Stage 1: Geo-IP Origin / Remote VTEP */}
                <g
                  onClick={() => setActivePipelineStage('origin')}
                  className="cursor-pointer"
                >
                  <rect
                    x="18"
                    y="44"
                    width="134"
                    height="96"
                    rx="7"
                    fill={activePipelineStage === 'origin' ? '#172554' : '#0f172a'}
                    stroke={activePipelineStage === 'origin' ? '#38bdf8' : '#334155'}
                    strokeWidth={activePipelineStage === 'origin' ? 1.8 : 1}
                  />
                  <text x="28" y="62" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                    1. Geo-IP Origin
                  </text>
                  <text x="28" y="78" fontSize="9.5" fontFamily="monospace" fill="#38bdf8">
                    {selectedVector?.originCity ?? 'Moscow'}, {selectedVector?.originCode ?? 'RU'}
                  </text>
                  <text x="28" y="94" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    {selectedVector?.sourceIp ?? '185.220.101.42'}
                  </text>
                  <text x="28" y="110" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    {selectedVector?.asn ?? 'AS49505'}
                  </text>
                  <text x="28" y="128" fontSize="8.5" fontFamily="monospace" fill="#64748b">
                    Remote VTEP / Peer
                  </text>
                </g>

                {/* Stage 2: Underlay NIC & Outer UDP Demux */}
                <g
                  onClick={() => setActivePipelineStage('underlay')}
                  className="cursor-pointer"
                >
                  <rect
                    x="184"
                    y="44"
                    width="138"
                    height="96"
                    rx="7"
                    fill={activePipelineStage === 'underlay' ? '#164e63' : '#0f172a'}
                    stroke={activePipelineStage === 'underlay' ? '#22d3ee' : '#334155'}
                    strokeWidth={activePipelineStage === 'underlay' ? 1.8 : 1}
                  />
                  <text x="194" y="62" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                    2. Underlay Demux
                  </text>
                  <text x="194" y="78" fontSize="9.5" fontFamily="monospace" fill="#22d3ee">
                    VXLAN · UDP/4789
                  </text>
                  <text x="194" y="93" fontSize="9.5" fontFamily="monospace" fill="#c4b5fd">
                    GENEVE · UDP/6081
                  </text>
                  <text x="194" y="110" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    uRPF + VTEP ACL
                  </text>
                  <text x="194" y="128" fontSize="8.5" fontFamily="monospace" fill="#64748b">
                    NIC RSS / XDP Hook
                  </text>
                </g>

                {/* Stage 3: Overlay Decap & TLV Parser */}
                <g
                  onClick={() => setActivePipelineStage('decap')}
                  className="cursor-pointer"
                >
                  <rect
                    x="358"
                    y="44"
                    width="138"
                    height="96"
                    rx="7"
                    fill={activePipelineStage === 'decap' ? '#2e1065' : '#0f172a'}
                    stroke={activePipelineStage === 'decap' ? '#a78bfa' : '#334155'}
                    strokeWidth={activePipelineStage === 'decap' ? 1.8 : 1}
                  />
                  <text x="368" y="62" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                    3. Decap &amp; TLV Parse
                  </text>
                  <text x="368" y="78" fontSize="9.5" fontFamily="monospace" fill="#a78bfa">
                    {selectedVector?.vni ? `24-bit VNI ${selectedVector.vni}` : 'Bypass (Raw L3)'}
                  </text>
                  <text x="368" y="94" fontSize="9" fontFamily="monospace" fill="#cbd5e1">
                    {selectedVector?.encapsulation === 'GENEVE'
                      ? `${selectedVector.geneveTlvs.length} TLVs + C-Bit Guard`
                      : selectedVector?.encapsulation === 'VXLAN'
                        ? 'Flags 0x08 (I-Bit=1)'
                        : 'No Outer Tunnel'}
                  </text>
                  <text x="368" y="110" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    Strip +{selectedVector?.mtuOverheadBytes ?? 50}B Outer
                  </text>
                  <text x="368" y="128" fontSize="8.5" fontFamily="monospace" fill="#64748b">
                    SPIFFE / SGT Extract
                  </text>
                </g>

                {/* Stage 4: Multi-Tenant VRF & Microseg Firewall */}
                <g
                  onClick={() => setActivePipelineStage('policy')}
                  className="cursor-pointer"
                >
                  <rect
                    x="528"
                    y="44"
                    width="138"
                    height="96"
                    rx="7"
                    fill={activePipelineStage === 'policy' ? '#0f293a' : '#0f172a'}
                    stroke={activePipelineStage === 'policy' ? '#38bdf8' : '#334155'}
                    strokeWidth={activePipelineStage === 'policy' ? 1.8 : 1}
                  />
                  <text x="538" y="62" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                    4. VRF Policy Engine
                  </text>
                  <text x="538" y="78" fontSize="9.5" fontFamily="monospace" fill="#34d399">
                    {activeRecord?.vrfId ?? 'VRF-1010'} · {activeRecord?.tenantShortCode ?? 'OIV-GRID'}
                  </text>
                  <text x="538" y="94" fontSize="9" fontFamily="monospace" fill="#cbd5e1">
                    Rule {selectedVector?.matchedRuleId ?? 'ZTM-01'}
                  </text>
                  <text x="538" y="110" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    IT ↔ DMZ ↔ OT ACL
                  </text>
                  <text x="538" y="128" fontSize="8.5" fontFamily="monospace" fill="#64748b">
                    Stateful L4/L7 DPI
                  </text>
                </g>

                {/* Stage 5A & 5B: Egress Target Subnet vs Kernel Blackhole */}
                <g
                  onClick={() => setActivePipelineStage('egress')}
                  className="cursor-pointer"
                >
                  <rect
                    x="704"
                    y="38"
                    width="98"
                    height="54"
                    rx="6"
                    fill={
                      selectedVector?.action === 'INSPECTED'
                        ? '#064e3b'
                        : activePipelineStage === 'egress'
                          ? '#1e293b'
                          : '#0f172a'
                    }
                    stroke={selectedVector?.action === 'INSPECTED' ? '#34d399' : '#334155'}
                    strokeWidth={selectedVector?.action === 'INSPECTED' ? 1.6 : 1}
                  />
                  <text x="712" y="56" fontSize="9.5" fontFamily="monospace" fontWeight="700" fill="#a7f3d0">
                    5A. Forward
                  </text>
                  <text x="712" y="70" fontSize="8.8" fontFamily="monospace" fill="#cbd5e1">
                    {selectedVector?.targetZone ?? 'DMZ'}
                  </text>
                  <text x="712" y="83" fontSize="8" fontFamily="monospace" fill="#6ee7b7">
                    Tarpit / DPI Log
                  </text>

                  <rect
                    x="704"
                    y="104"
                    width="98"
                    height="56"
                    rx="6"
                    fill={
                      selectedVector?.action === 'BLOCKED'
                        ? '#4c0519'
                        : activePipelineStage === 'egress'
                          ? '#1e293b'
                          : '#0f172a'
                    }
                    stroke={selectedVector?.action === 'BLOCKED' ? '#fb7185' : '#334155'}
                    strokeWidth={selectedVector?.action === 'BLOCKED' ? 1.8 : 1}
                  />
                  <text x="712" y="122" fontSize="9.5" fontFamily="monospace" fontWeight="700" fill="#fda4af">
                    5B. Drop
                  </text>
                  <text x="712" y="136" fontSize="8.8" fontFamily="monospace" fill="#fecdd3">
                    XDP / PF Table
                  </text>
                  <text x="712" y="149" fontSize="8" fontFamily="monospace" fill="#fb7185">
                    0% Lateral Leak
                  </text>
                </g>
              </svg>
            </div>

            {/* Interactive Stage Explanation Strip */}
            <div className="bg-slate-950/90 border border-slate-800 rounded-md px-3 py-2 text-[11px] text-slate-300 flex flex-wrap items-center justify-between gap-2">
              {activePipelineStage === 'origin' && (
                <span>
                  <strong className="text-cyan-300 font-mono">Stage 1 · Geo-IP Origin:</strong>{' '}
                  Incoming traffic originates from {selectedVector?.originCity} ({selectedVector?.asn}) and enters the edge peering fabric before overlay tunnel termination.
                </span>
              )}
              {activePipelineStage === 'underlay' && (
                <span>
                  <strong className="text-cyan-300 font-mono">Stage 2 · Underlay Demux:</strong>{' '}
                  Hardware RSS hashes the outer UDP source port for multi-core ECMP distribution and dispatches UDP/4789 to the VXLAN VTEP engine or UDP/6081 to the GENEVE TEP parser.
                </span>
              )}
              {activePipelineStage === 'decap' && (
                <span>
                  <strong className="text-violet-300 font-mono">Stage 3 · Decap &amp; TLV Parse:</strong>{' '}
                  Validates the 24-bit VNI against tenant isolation tables; for GENEVE frames, extracts variable-length TLV security context (NSX SGT, SPIFFE SVID) and drops unknown Critical (C-bit) options per RFC 8926.
                </span>
              )}
              {activePipelineStage === 'policy' && (
                <span>
                  <strong className="text-emerald-300 font-mono">Stage 4 · Multi-Tenant VRF Engine:</strong>{' '}
                  Evaluates inner L3/L4/L7 payloads strictly inside {activeRecord?.vrfId ?? 'VRF-1010'} so compromised VXLAN/GENEVE tunnels can never pivot across tenants or cross IT Campus → OT Subnets.
                </span>
              )}
              {activePipelineStage === 'egress' && (
                <span>
                  <strong className="text-rose-300 font-mono">Stage 5 · Kernel Verdict:</strong>{' '}
                  Blocked trajectories terminate immediately in the kernel blackhole table (PF/nftables/XDP), while inspected flows are forwarded with MSS clamping to {selectedVector?.targetZone ?? 'DMZ'}.
                </span>
              )}
            </div>
          </div>

          {/* Diagram B: Wire-Format Packet Encapsulation Anatomy (VXLAN vs GENEVE) */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-lg p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Layers className="w-4 h-4 text-violet-400" />
                <h4 className="text-xs font-bold text-slate-100">
                  Architecture Diagram 2 — Wire-Format Encapsulation Anatomy (VXLAN RFC 7348 vs. GENEVE RFC 8926)
                </h4>
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                Click any header segment to inspect byte offsets &amp; firewall checks
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {/* VXLAN Wire Frame */}
              <div className="bg-slate-950/90 border border-cyan-900/60 rounded-lg p-3 space-y-2">
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="font-bold text-cyan-300">VXLAN · RFC 7348 · UDP/4789</span>
                  <span className="text-slate-400 tabular-nums">Fixed +50 B Overhead · MTU 1450 B</span>
                </div>
                <div className="grid grid-cols-12 gap-1 text-[10px] font-mono text-center">
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('outer_eth')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'outer_eth'
                        ? 'bg-slate-700 border-cyan-400 text-white'
                        : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    <div className="font-bold">O-Eth</div>
                    <div className="text-[9px] text-slate-400">14B</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('outer_ip')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'outer_ip'
                        ? 'bg-slate-700 border-cyan-400 text-white'
                        : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    <div className="font-bold">O-IP</div>
                    <div className="text-[9px] text-slate-400">20B</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('outer_udp')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'outer_udp'
                        ? 'bg-cyan-900/90 border-cyan-400 text-cyan-100'
                        : 'bg-cyan-950/60 border-cyan-800/70 text-cyan-200 hover:border-cyan-500'
                    }`}
                  >
                    <div className="font-bold">UDP</div>
                    <div className="text-[9px] text-cyan-300">4789</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('vxlan_hdr')}
                    className={`col-span-3 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'vxlan_hdr'
                        ? 'bg-cyan-800/90 border-cyan-300 text-white'
                        : 'bg-cyan-950/85 border-cyan-700/80 text-cyan-200 hover:border-cyan-400'
                    }`}
                  >
                    <div className="font-bold">VXLAN 8B</div>
                    <div className="text-[9px] text-cyan-300">Flags · 24b VNI</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('inner_frame')}
                    className={`col-span-3 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'inner_frame'
                        ? 'bg-emerald-900/80 border-emerald-400 text-emerald-100'
                        : 'bg-emerald-950/45 border-emerald-800/70 text-emerald-200 hover:border-emerald-500'
                    }`}
                  >
                    <div className="font-bold">Inner L2+</div>
                    <div className="text-[9px] text-emerald-300">Tenant Frame</div>
                  </button>
                </div>
                {/* 32-bit VXLAN Bitfield Sub-layout */}
                <div className="grid grid-cols-4 gap-1 pt-1 text-[9.5px] font-mono text-slate-300">
                  <div className="bg-slate-900/90 border border-slate-800 rounded px-2 py-1">
                    <span className="text-cyan-400">0–7:</span> Flags (0x08 I)
                  </div>
                  <div className="col-span-3 bg-slate-900/90 border border-slate-800 rounded px-2 py-1">
                    <span className="text-slate-500">8–31:</span> Reserved (24-bit zero)
                  </div>
                  <div className="col-span-3 bg-cyan-950/50 border border-cyan-800/60 rounded px-2 py-1 text-cyan-200 font-semibold">
                    32–55: 24-bit VNI ({activeRecord?.vni ?? 10100} · 16.7M tenants)
                  </div>
                  <div className="bg-slate-900/90 border border-slate-800 rounded px-2 py-1">
                    <span className="text-slate-500">56–63:</span> Rsvd
                  </div>
                </div>
              </div>

              {/* GENEVE Wire Frame */}
              <div className="bg-slate-950/90 border border-violet-900/60 rounded-lg p-3 space-y-2">
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="font-bold text-violet-300">GENEVE · RFC 8926 · UDP/6081</span>
                  <span className="text-slate-400 tabular-nums">50 B + 4n TLVs · Extensible</span>
                </div>
                <div className="grid grid-cols-12 gap-1 text-[10px] font-mono text-center">
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('outer_eth')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'outer_eth'
                        ? 'bg-slate-700 border-violet-400 text-white'
                        : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    <div className="font-bold">O-Eth</div>
                    <div className="text-[9px] text-slate-400">14B</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('outer_ip')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'outer_ip'
                        ? 'bg-slate-700 border-violet-400 text-white'
                        : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    <div className="font-bold">O-IP</div>
                    <div className="text-[9px] text-slate-400">20B</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('outer_udp')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'outer_udp'
                        ? 'bg-violet-900/90 border-violet-400 text-violet-100'
                        : 'bg-violet-950/60 border-violet-800/70 text-violet-200 hover:border-violet-500'
                    }`}
                  >
                    <div className="font-bold">UDP</div>
                    <div className="text-[9px] text-violet-300">6081</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('geneve_base')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'geneve_base'
                        ? 'bg-violet-800/90 border-violet-300 text-white'
                        : 'bg-violet-950/85 border-violet-700/80 text-violet-200 hover:border-violet-400'
                    }`}
                  >
                    <div className="font-bold">Base</div>
                    <div className="text-[9px] text-violet-300">8B+VNI</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('geneve_tlv')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'geneve_tlv'
                        ? 'bg-fuchsia-800/90 border-fuchsia-300 text-white'
                        : 'bg-fuchsia-950/75 border-fuchsia-700/70 text-fuchsia-200 hover:border-fuchsia-400'
                    }`}
                  >
                    <div className="font-bold">TLVs</div>
                    <div className="text-[9px] text-fuchsia-300">0–252B</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedPacketField('inner_frame')}
                    className={`col-span-2 py-2 px-1 rounded border transition-colors cursor-pointer ${
                      selectedPacketField === 'inner_frame'
                        ? 'bg-emerald-900/80 border-emerald-400 text-emerald-100'
                        : 'bg-emerald-950/45 border-emerald-800/70 text-emerald-200 hover:border-emerald-500'
                    }`}
                  >
                    <div className="font-bold">Inner</div>
                    <div className="text-[9px] text-emerald-300">L2+</div>
                  </button>
                </div>
                {/* 32-bit GENEVE Bitfield Sub-layout */}
                <div className="grid grid-cols-4 gap-1 pt-1 text-[9.5px] font-mono text-slate-300">
                  <div className="bg-slate-900/90 border border-slate-800 rounded px-2 py-1">
                    <span className="text-violet-400">Ver/Len:</span> 0 / 9×4B
                  </div>
                  <div className="bg-slate-900/90 border border-slate-800 rounded px-2 py-1">
                    <span className="text-violet-400">Flags:</span> O=0 C=1
                  </div>
                  <div className="col-span-2 bg-slate-900/90 border border-slate-800 rounded px-2 py-1">
                    <span className="text-violet-400">Proto:</span> 0x6558 (TEB Eth)
                  </div>
                  <div className="col-span-2 bg-violet-950/50 border border-violet-800/60 rounded px-2 py-1 text-violet-200 font-semibold">
                    24-bit VNI ({activeRecord?.vni ?? 10100})
                  </div>
                  <div className="col-span-2 bg-fuchsia-950/50 border border-fuchsia-800/60 rounded px-2 py-1 text-fuchsia-200 font-semibold">
                    TLV: SGT + SPIFFE SVID + Zone
                  </div>
                </div>
              </div>
            </div>

            {/* Selected Packet Field Inspector Strip */}
            <div className="bg-slate-950/95 border border-slate-800 rounded-md p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
              <div className="space-y-1">
                <div className="flex items-center gap-2 flex-wrap font-mono">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  <span className="font-bold text-slate-100">{activeFieldSpec.label}</span>
                  <span className="text-[11px] text-slate-400">
                    {activeFieldSpec.offset} · {activeFieldSpec.sizeBytes}
                  </span>
                </div>
                <p className="text-[11px] text-slate-300">{activeFieldSpec.summary}</p>
                <p className="text-[11px] text-emerald-300 font-mono flex items-center gap-1.5">
                  <Lock className="w-3 h-3 shrink-0" />
                  <span>Firewall Enforcement: {activeFieldSpec.firewallCheck}</span>
                </p>
              </div>
            </div>
          </div>

          {/* Diagram C: Concise VXLAN vs. GENEVE Engineering Comparison Matrix */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-3.5 py-2 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-bold text-slate-200">
                Overlay Fabric Protocol Matrix — VXLAN vs. GENEVE Enforcement
              </span>
              <span className="text-[10px] font-mono text-slate-400">
                Multi-Tenant 24-bit VNI Space (16,777,216 Segments)
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-slate-950/80 text-slate-400 font-mono border-b border-slate-800">
                    <th className="py-2 px-3 font-semibold">Capability</th>
                    <th className="py-2 px-3 font-semibold text-cyan-300">VXLAN (RFC 7348)</th>
                    <th className="py-2 px-3 font-semibold text-violet-300">GENEVE (RFC 8926)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono tabular-nums text-slate-300">
                  <tr>
                    <td className="py-1.5 px-3 text-slate-400">Outer Transport</td>
                    <td className="py-1.5 px-3">UDP/4789 (IANA Standard)</td>
                    <td className="py-1.5 px-3">UDP/6081 (IANA Standard)</td>
                  </tr>
                  <tr>
                    <td className="py-1.5 px-3 text-slate-400">Header Overhead</td>
                    <td className="py-1.5 px-3">Fixed 50 B (14+20+8+8) · Inner MTU 1450 B</td>
                    <td className="py-1.5 px-3">50 B + Variable TLVs (up to +252 B)</td>
                  </tr>
                  <tr>
                    <td className="py-1.5 px-3 text-slate-400">Security Context / Metadata</td>
                    <td className="py-1.5 px-3">24-bit VNI + BGP EVPN Route Target only</td>
                    <td className="py-1.5 px-3">VNI + Variable TLVs (NSX SGT, SPIFFE SVID, Zone)</td>
                  </tr>
                  <tr>
                    <td className="py-1.5 px-3 text-slate-400">Hardware &amp; Data-Plane Fit</td>
                    <td className="py-1.5 px-3">Leaf/Spine ASICs, OpenBSD PF, Linux EVPN</td>
                    <td className="py-1.5 px-3">VMware NSX-T, OVN/Kubernetes, Cilium eBPF, SmartNICs</td>
                  </tr>
                  <tr>
                    <td className="py-1.5 px-3 text-slate-400">AegisCore Inspection Mode</td>
                    <td className="py-1.5 px-3">
                      <span className="inline-flex items-center gap-1 text-emerald-300">
                        <CheckCircle2 className="w-3 h-3" />
                        VTEP Allowlist + VNI-to-VRF Lock
                      </span>
                    </td>
                    <td className="py-1.5 px-3">
                      <span className="inline-flex items-center gap-1 text-emerald-300">
                        <CheckCircle2 className="w-3 h-3" />
                        C-Bit TLV Guard + Zero-Trust Identity Tagging
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
