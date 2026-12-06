import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  CheckCircle2,
  Network,
  RotateCcw,
  Wrench,
  Zap,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

type NeutronNodeKind = 'router' | 'subnet' | 'port';

interface NeutronNode {
  id: string;
  label: string;
  kind: NeutronNodeKind;
  tier: 0 | 1 | 2;
  neutronUuid: string;
  cidrOrIp: string;
  configuredMtu: number;
  expectedMtu: number;
  encap: string;
  detail: string;
}

interface NeutronLink {
  id: string;
  source: string;
  target: string;
  sourceMtu: number;
  targetMtu: number;
  linkType: 'router-subnet' | 'subnet-port';
  protocol: string;
}

interface TenantTopologyPreset {
  tenantId: string;
  tenantName: string;
  overlayMode: string;
  baselineMtu: number;
  nodes: NeutronNode[];
  links: NeutronLink[];
}

const TENANT_PRESETS: TenantTopologyPreset[] = [
  {
    tenantId: 'telco-5g-nfv',
    tenantName: 'Telco-5G-Core (NFV)',
    overlayMode: 'OVN GENEVE + SR-IOV Jumbo',
    baselineMtu: 8942,
    nodes: [
      {
        id: 'vr-5g-gw',
        label: 'vRouter-5G-Core-GW',
        kind: 'router',
        tier: 0,
        neutronUuid: 'rtr-9f41-5g01',
        cidrOrIp: '10.14.0.1 (ECMP)',
        configuredMtu: 8942,
        expectedMtu: 8942,
        encap: 'GENEVE (58B hdr)',
        detail: 'HA OVN distributed router peering BGP EVPN with 5G UPF & carrier core.',
      },
      {
        id: 'vr-ims-edge',
        label: 'vRouter-IMS-Edge',
        kind: 'router',
        tier: 0,
        neutronUuid: 'rtr-9f41-ims2',
        cidrOrIp: '10.14.20.1',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'GENEVE (58B hdr)',
        detail: 'SIP/Diameter VoNR edge router enforcing stateful OVN ACLs.',
      },
      {
        id: 'sub-n3-gtpu',
        label: 'subnet-n3-gtpu',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-14a0-n301',
        cidrOrIp: '10.14.10.0/24',
        configuredMtu: 8942,
        expectedMtu: 8942,
        encap: 'Jumbo GENEVE',
        detail: 'High-throughput 5G N3 GTP-U user plane subnet requiring Jumbo frames.',
      },
      {
        id: 'sub-n2-sig',
        label: 'subnet-n2-signaling',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-14a0-n202',
        cidrOrIp: '10.14.20.0/24',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'Standard GENEVE',
        detail: 'NGAP/Diameter control signaling subnet with DSCP EF priority.',
      },
      {
        id: 'sub-oam',
        label: 'subnet-nfv-oam',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-14a0-oam3',
        cidrOrIp: '10.14.30.0/24',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'Standard GENEVE',
        detail: 'Out-of-band telemetry and mTLS management subnet.',
      },
      {
        id: 'p-upf-01',
        label: 'port-upf-sriov-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-5g-upf01',
        cidrOrIp: '10.14.10.11 · fa:16:3e:4a:01',
        configuredMtu: 1442,
        expectedMtu: 8942,
        encap: 'SR-IOV VF-0',
        detail: 'UPF data-plane port misconfigured at 1442 MTU on an 8942 Jumbo subnet — causing GTP-U fragmentation.',
      },
      {
        id: 'p-upf-02',
        label: 'port-upf-sriov-02',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-5g-upf02',
        cidrOrIp: '10.14.10.12 · fa:16:3e:4a:02',
        configuredMtu: 8942,
        expectedMtu: 8942,
        encap: 'SR-IOV VF-1',
        detail: 'Standby UPF SR-IOV port aligned with 8942 Jumbo MTU.',
      },
      {
        id: 'p-amf-01',
        label: 'port-amf-dpdk-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-5g-amf01',
        cidrOrIp: '10.14.20.21 · fa:16:3e:4b:11',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'DPDK vhost-user',
        detail: 'AMF signaling port running OVN GENEVE 1442 MTU.',
      },
      {
        id: 'p-smf-01',
        label: 'port-smf-sba-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-5g-smf01',
        cidrOrIp: '10.14.20.22 · fa:16:3e:4b:12',
        configuredMtu: 1500,
        expectedMtu: 1442,
        encap: 'OVN VirtIO',
        detail: 'SMF control port set to 1500 MTU without GENEVE 58B deduction — triggering PMTU blackholes.',
      },
      {
        id: 'p-oam-01',
        label: 'port-spire-oam-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-5g-oam01',
        cidrOrIp: '10.14.30.15 · fa:16:3e:4c:05',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'OVN VirtIO',
        detail: 'SPIRE workload attestation agent port on OAM subnet.',
      },
    ],
    links: [
      { id: 'l1', source: 'vr-5g-gw', target: 'sub-n3-gtpu', sourceMtu: 8942, targetMtu: 8942, linkType: 'router-subnet', protocol: 'OVN LR-Port' },
      { id: 'l2', source: 'vr-5g-gw', target: 'sub-oam', sourceMtu: 8942, targetMtu: 1442, linkType: 'router-subnet', protocol: 'OVN LR-Port (Clamp)' },
      { id: 'l3', source: 'vr-ims-edge', target: 'sub-n2-sig', sourceMtu: 1442, targetMtu: 1442, linkType: 'router-subnet', protocol: 'OVN LR-Port' },
      { id: 'l4', source: 'sub-n3-gtpu', target: 'p-upf-01', sourceMtu: 8942, targetMtu: 1442, linkType: 'subnet-port', protocol: 'SR-IOV Trunk' },
      { id: 'l5', source: 'sub-n3-gtpu', target: 'p-upf-02', sourceMtu: 8942, targetMtu: 8942, linkType: 'subnet-port', protocol: 'SR-IOV Trunk' },
      { id: 'l6', source: 'sub-n2-sig', target: 'p-amf-01', sourceMtu: 1442, targetMtu: 1442, linkType: 'subnet-port', protocol: 'DPDK vhost' },
      { id: 'l7', source: 'sub-n2-sig', target: 'p-smf-01', sourceMtu: 1442, targetMtu: 1500, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
      { id: 'l8', source: 'sub-oam', target: 'p-oam-01', sourceMtu: 1442, targetMtu: 1442, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
    ],
  },
  {
    tenantId: 'sovereign-finops',
    tenantName: 'Sovereign-FinOps (Banking)',
    overlayMode: 'OVN EVPN-VXLAN (1450 MTU)',
    baselineMtu: 1450,
    nodes: [
      {
        id: 'vr-fin-core',
        label: 'vRouter-Fin-Core',
        kind: 'router',
        tier: 0,
        neutronUuid: 'rtr-50b1-fin1',
        cidrOrIp: '10.50.8.1',
        configuredMtu: 1450,
        expectedMtu: 1450,
        encap: 'VXLAN (50B hdr)',
        detail: 'Primary DORA-compliant banking core virtual router.',
      },
      {
        id: 'vr-hsm-gw',
        label: 'vRouter-Barbican-HSM',
        kind: 'router',
        tier: 0,
        neutronUuid: 'rtr-50b1-hsm2',
        cidrOrIp: '10.50.16.1',
        configuredMtu: 1450,
        expectedMtu: 1450,
        encap: 'VXLAN (50B hdr)',
        detail: 'Isolated KMS router enforcing strict mTLS to Barbican HSM.',
      },
      {
        id: 'sub-ledger',
        label: 'subnet-ledger-db',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-50b1-ldb1',
        cidrOrIp: '10.50.8.0/24',
        configuredMtu: 1450,
        expectedMtu: 1450,
        encap: 'EVPN-VXLAN',
        detail: 'MariaDB Galera & settlement ledger replication subnet.',
      },
      {
        id: 'sub-kms',
        label: 'subnet-barbican-kms',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-50b1-kms2',
        cidrOrIp: '10.50.16.0/24',
        configuredMtu: 1450,
        expectedMtu: 1450,
        encap: 'EVPN-VXLAN',
        detail: 'LUKS2 DEK custody & KMIP key escrow subnet.',
      },
      {
        id: 'p-galera-01',
        label: 'port-galera-repl-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-fin-gal01',
        cidrOrIp: '10.50.8.14 · fa:16:3e:80:11',
        configuredMtu: 1450,
        expectedMtu: 1450,
        encap: 'OVN VirtIO',
        detail: 'Galera primary replication port aligned to 1450 VXLAN MTU.',
      },
      {
        id: 'p-galera-02',
        label: 'port-galera-repl-02',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-fin-gal02',
        cidrOrIp: '10.50.8.15 · fa:16:3e:80:12',
        configuredMtu: 1500,
        expectedMtu: 1450,
        encap: 'OVN VirtIO',
        detail: 'Galera replica NIC configured at 1500 MTU on a 1450 VXLAN subnet — risking SST snapshot stalls.',
      },
      {
        id: 'p-hsm-01',
        label: 'port-barbican-kmip-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-fin-hsm01',
        cidrOrIp: '10.50.16.20 · fa:16:3e:81:04',
        configuredMtu: 1450,
        expectedMtu: 1450,
        encap: 'OVN VirtIO',
        detail: 'Barbican KMIP proxy port with nominal 1450 MTU.',
      },
    ],
    links: [
      { id: 'fl1', source: 'vr-fin-core', target: 'sub-ledger', sourceMtu: 1450, targetMtu: 1450, linkType: 'router-subnet', protocol: 'OVN EVPN' },
      { id: 'fl2', source: 'vr-hsm-gw', target: 'sub-kms', sourceMtu: 1450, targetMtu: 1450, linkType: 'router-subnet', protocol: 'OVN EVPN' },
      { id: 'fl3', source: 'sub-ledger', target: 'p-galera-01', sourceMtu: 1450, targetMtu: 1450, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
      { id: 'fl4', source: 'sub-ledger', target: 'p-galera-02', sourceMtu: 1450, targetMtu: 1500, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
      { id: 'fl5', source: 'sub-kms', target: 'p-hsm-01', sourceMtu: 1450, targetMtu: 1450, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
    ],
  },
  {
    tenantId: 'secops-opencti',
    tenantName: 'SecOps-OpenCTI (SOC)',
    overlayMode: 'OVN GENEVE (1442 MTU)',
    baselineMtu: 1442,
    nodes: [
      {
        id: 'vr-soc-gw',
        label: 'vRouter-SOC-Ingest',
        kind: 'router',
        tier: 0,
        neutronUuid: 'rtr-72c0-soc1',
        cidrOrIp: '10.72.4.1',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'GENEVE (58B hdr)',
        detail: 'SOC telemetry aggregation virtual router.',
      },
      {
        id: 'sub-collect',
        label: 'subnet-siem-collect',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-72c0-col1',
        cidrOrIp: '10.72.4.0/24',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'GENEVE',
        detail: 'High-rate Zeek/Suricata & eBPF telemetry ingest subnet.',
      },
      {
        id: 'sub-vault',
        label: 'subnet-opencti-vault',
        kind: 'subnet',
        tier: 1,
        neutronUuid: 'sub-72c0-vlt2',
        cidrOrIp: '10.72.8.0/24',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'GENEVE',
        detail: 'STIX/TAXII threat intelligence store subnet.',
      },
      {
        id: 'p-zeek-01',
        label: 'port-zeek-tap-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-soc-zk01',
        cidrOrIp: '10.72.4.18 · fa:16:3e:91:01',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'OVN VirtIO',
        detail: 'Zeek sensor mirror port synced to 1442 MTU.',
      },
      {
        id: 'p-cti-01',
        label: 'port-opencti-api-01',
        kind: 'port',
        tier: 2,
        neutronUuid: 'prt-soc-cti1',
        cidrOrIp: '10.72.8.22 · fa:16:3e:92:02',
        configuredMtu: 1442,
        expectedMtu: 1442,
        encap: 'OVN VirtIO',
        detail: 'OpenCTI GraphQL ingest port synced to 1442 MTU.',
      },
    ],
    links: [
      { id: 'sl1', source: 'vr-soc-gw', target: 'sub-collect', sourceMtu: 1442, targetMtu: 1442, linkType: 'router-subnet', protocol: 'OVN LR-Port' },
      { id: 'sl2', source: 'vr-soc-gw', target: 'sub-vault', sourceMtu: 1442, targetMtu: 1442, linkType: 'router-subnet', protocol: 'OVN LR-Port' },
      { id: 'sl3', source: 'sub-collect', target: 'p-zeek-01', sourceMtu: 1442, targetMtu: 1442, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
      { id: 'sl4', source: 'sub-vault', target: 'p-cti-01', sourceMtu: 1442, targetMtu: 1442, linkType: 'subnet-port', protocol: 'OVN Logical Port' },
    ],
  },
];

function isLinkMismatch(link: NeutronLink): boolean {
  return link.sourceMtu !== link.targetMtu;
}

export const NeutronVirtualNetworkTopologyCard: React.FC = () => {
  const [presets, setPresets] = useState<TenantTopologyPreset[]>(TENANT_PRESETS);
  const [activeTenantId, setActiveTenantId] = useState<string>(TENANT_PRESETS[0].tenantId);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('p-upf-01');
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const activeTenant = useMemo(
    () => presets.find((p) => p.tenantId === activeTenantId) ?? presets[0],
    [presets, activeTenantId]
  );

  const mismatchLinks = useMemo(
    () => activeTenant.links.filter(isLinkMismatch),
    [activeTenant]
  );

  const selectedNode = useMemo(
    () =>
      activeTenant.nodes.find((n) => n.id === selectedNodeId) ??
      activeTenant.nodes.find((n) => n.configuredMtu !== n.expectedMtu) ??
      activeTenant.nodes[0],
    [activeTenant, selectedNodeId]
  );

  // Render D3 multi-tenant virtual router -> subnet -> port topology
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 760;
    const height = 340;
    const tierX = [112, 375, 632];

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const rootG = svg.append('g').attr('class', 'neutron-topology-root');

    // Subtle column tier guides
    const tierLabels = ['VIRTUAL ROUTERS', 'TENANT SUBNETS', 'ACTIVE NEUTRON PORTS'];
    tierX.forEach((x, idx) => {
      rootG
        .append('text')
        .attr('x', x)
        .attr('y', 22)
        .attr('text-anchor', 'middle')
        .attr('fill', '#64748b')
        .attr('font-size', 10)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 600)
        .text(tierLabels[idx]);
    });

    // Compute deterministic y positions per tier
    const posMap = new Map<string, { x: number; y: number; node: NeutronNode }>();
    ([0, 1, 2] as const).forEach((tier) => {
      const tierNodes = activeTenant.nodes.filter((n) => n.tier === tier);
      const topPad = 56;
      const bottomPad = 32;
      const usableH = height - topPad - bottomPad;
      tierNodes.forEach((node, idx) => {
        const y =
          tierNodes.length === 1
            ? topPad + usableH / 2
            : topPad + (usableH / (tierNodes.length - 1)) * idx;
        posMap.set(node.id, { x: tierX[tier], y, node });
      });
    });

    // Draw smooth horizontal links via d3.linkHorizontal
    const linkGen = d3
      .linkHorizontal<{ source: [number, number]; target: [number, number] }, [number, number]>()
      .x((d) => d[0])
      .y((d) => d[1]);

    const linksG = rootG.append('g').attr('class', 'links');
    activeTenant.links.forEach((link) => {
      const s = posMap.get(link.source);
      const t = posMap.get(link.target);
      if (!s || !t) return;

      const mismatch = isLinkMismatch(link);
      const pathData = linkGen({
        source: [s.x + 68, s.y],
        target: [t.x - 68, t.y],
      });

      linksG
        .append('path')
        .attr('d', pathData ?? '')
        .attr('fill', 'none')
        .attr('stroke', mismatch ? '#f43f5e' : '#334155')
        .attr('stroke-width', mismatch ? 2.6 : 1.75)
        .attr('stroke-dasharray', mismatch ? '6 4' : 'none')
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedNodeId(t.node.id);
          setActionNotice(null);
        });

      // Midpoint MTU label
      const midX = (s.x + t.x) / 2;
      const midY = (s.y + t.y) / 2 - 7;
      linksG
        .append('text')
        .attr('x', midX)
        .attr('y', midY)
        .attr('text-anchor', 'middle')
        .attr('fill', mismatch ? '#fda4af' : '#64748b')
        .attr('font-size', mismatch ? 9.5 : 9)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', mismatch ? 700 : 500)
        .text(mismatch ? `MTU ${link.sourceMtu} ≠ ${link.targetMtu}` : `MTU ${link.targetMtu}`);
    });

    // Draw nodes
    const nodesG = rootG.append('g').attr('class', 'nodes');
    activeTenant.nodes.forEach((node) => {
      const pos = posMap.get(node.id);
      if (!pos) return;
      const hasMismatch = node.configuredMtu !== node.expectedMtu;
      const isSelected = selectedNode?.id === node.id;

      const nodeG = nodesG
        .append('g')
        .attr('transform', `translate(${pos.x}, ${pos.y})`)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedNodeId(node.id);
          setActionNotice(null);
        });

      const strokeColor = hasMismatch
        ? '#f43f5e'
        : isSelected
        ? '#22d3ee'
        : node.kind === 'router'
        ? '#38bdf8'
        : node.kind === 'subnet'
        ? '#818cf8'
        : '#10b981';

      const fillColor = hasMismatch
        ? '#2b0b14'
        : isSelected
        ? '#0c2738'
        : '#0f172a';

      nodeG
        .append('rect')
        .attr('x', -68)
        .attr('y', -22)
        .attr('width', 136)
        .attr('height', 44)
        .attr('rx', node.kind === 'router' ? 8 : node.kind === 'subnet' ? 6 : 4)
        .attr('fill', fillColor)
        .attr('stroke', strokeColor)
        .attr('stroke-width', isSelected || hasMismatch ? 2 : 1.25);

      // Node title
      nodeG
        .append('text')
        .attr('x', 0)
        .attr('y', -4)
        .attr('text-anchor', 'middle')
        .attr('fill', '#f8fafc')
        .attr('font-size', 10)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(node.label.length > 19 ? `${node.label.slice(0, 18)}…` : node.label);

      // Node MTU & kind subline
      nodeG
        .append('text')
        .attr('x', 0)
        .attr('y', 11)
        .attr('text-anchor', 'middle')
        .attr('fill', hasMismatch ? '#fda4af' : '#94a3b8')
        .attr('font-size', 9.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(
          hasMismatch
            ? `MTU ${node.configuredMtu} (Exp ${node.expectedMtu})`
            : `${node.kind.toUpperCase()} · MTU ${node.configuredMtu}`
        );
    });

    // Attach zoom/pan
    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.75, 1.85])
      .on('zoom', (event) => {
        rootG.attr('transform', event.transform.toString());
      });
    zoomBehaviorRef.current = zoom;
    svg.call(zoom);
  }, [activeTenant, selectedNode?.id]);

  const handleResetZoom = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(220)
      .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const handleAlignNodeMtu = (node: NeutronNode) => {
    setPresets((prev) =>
      prev.map((preset) => {
        if (preset.tenantId !== activeTenant.tenantId) return preset;
        const updatedNodes = preset.nodes.map((n) =>
          n.id === node.id ? { ...n, configuredMtu: n.expectedMtu } : n
        );
        const nodeMtuMap = new Map(updatedNodes.map((n) => [n.id, n.configuredMtu]));
        const updatedLinks = preset.links.map((l) => ({
          ...l,
          sourceMtu: nodeMtuMap.get(l.source) ?? l.sourceMtu,
          targetMtu: nodeMtuMap.get(l.target) ?? l.targetMtu,
        }));
        return { ...preset, nodes: updatedNodes, links: updatedLinks };
      })
    );
    setActionNotice(
      `[${formatZuluTime()}] Aligned Neutron ${node.kind} ${node.label} (${node.neutronUuid}) to MTU ${node.expectedMtu} via OVN NB/SB commit.`
    );
  };

  const handleReconcileAllTenantMtus = () => {
    setPresets((prev) =>
      prev.map((preset) => {
        if (preset.tenantId !== activeTenant.tenantId) return preset;
        const updatedNodes = preset.nodes.map((n) => ({ ...n, configuredMtu: n.expectedMtu }));
        const updatedLinks = preset.links.map((l) => {
          const targetNode = updatedNodes.find((n) => n.id === l.target);
          const aligned = targetNode?.expectedMtu ?? preset.baselineMtu;
          return { ...l, sourceMtu: aligned, targetMtu: aligned };
        });
        return { ...preset, nodes: updatedNodes, links: updatedLinks };
      })
    );
    setActionNotice(
      `[${formatZuluTime()}] Reconciled all virtual router, subnet, and port MTU mismatches for ${activeTenant.tenantName}.`
    );
  };

  const handleSimulateMtuDrift = () => {
    setPresets((prev) =>
      prev.map((preset) => {
        if (preset.tenantId !== activeTenant.tenantId) return preset;
        const targetPort = preset.nodes.find((n) => n.kind === 'port');
        if (!targetPort) return preset;
        const driftedMtu = targetPort.expectedMtu === 1500 ? 1442 : 1500;
        const updatedNodes = preset.nodes.map((n) =>
          n.id === targetPort.id ? { ...n, configuredMtu: driftedMtu } : n
        );
        const updatedLinks = preset.links.map((l) =>
          l.target === targetPort.id ? { ...l, targetMtu: driftedMtu } : l
        );
        setSelectedNodeId(targetPort.id);
        return { ...preset, nodes: updatedNodes, links: updatedLinks };
      })
    );
    setActionNotice(null);
  };

  return (
    <section
      aria-label="Neutron Virtual Network Topology Visualization"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                mismatchLinks.length > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {mismatchLinks.length > 0
                ? `${mismatchLinks.length} MTU Mismatch${mismatchLinks.length > 1 ? 'es' : ''} Detected`
                : 'MTU Parity Verified Across All Links'}
            </span>
            <span aria-hidden="true">·</span>
            <span>{activeTenant.overlayMode}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {activeTenant.nodes.filter((n) => n.kind === 'router').length} Routers ·{' '}
              {activeTenant.nodes.filter((n) => n.kind === 'subnet').length} Subnets ·{' '}
              {activeTenant.nodes.filter((n) => n.kind === 'port').length} Ports
            </span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Neutron Virtual Network Topology — Routers, Subnets &amp; MTU Parity (D3)</span>
          </h2>
          <p className="text-xs text-slate-400">
            Interactive D3 map of multi-tenant OpenStack Neutron virtual routers, subnets, and
            active ports with real-time overlay MTU mismatch detection (GENEVE / VXLAN / SR-IOV).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleSimulateMtuDrift}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-[11px] font-mono text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate MTU Drift</span>
          </button>

          {mismatchLinks.length > 0 && (
            <button
              type="button"
              onClick={handleReconcileAllTenantMtus}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Fix All MTU Mismatches ({mismatchLinks.length})</span>
            </button>
          )}
        </div>
      </div>

      {/* Multi-Tenant Selector + Zoom Reset */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="group"
          aria-label="Select OpenStack tenant network topology"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {presets.map((preset) => {
            const tenantMismatches = preset.links.filter(isLinkMismatch).length;
            const active = preset.tenantId === activeTenant.tenantId;
            return (
              <button
                key={preset.tenantId}
                type="button"
                onClick={() => {
                  setActiveTenantId(preset.tenantId);
                  setSelectedNodeId(preset.nodes[preset.nodes.length - 1]?.id ?? '');
                  setActionNotice(null);
                }}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {preset.tenantName}
                {tenantMismatches > 0 ? ` (${tenantMismatches} MTU)` : ''}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={handleResetZoom}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
        >
          <RotateCcw className="w-3 h-3" />
          <span>Reset Pan/Zoom</span>
        </button>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {/* D3 Canvas + Selected Node/Link Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 p-3 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[10.5px] font-mono text-slate-400">
            <span>Drag to pan · Scroll to zoom · Click any router, subnet, or port</span>
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-sky-300">Router</span>
              <span aria-hidden="true">·</span>
              <span className="text-indigo-300">Subnet</span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-300">Port (Aligned)</span>
              <span aria-hidden="true">·</span>
              <span className="text-rose-300 font-semibold">Dashed Rose = MTU Mismatch</span>
            </div>
          </div>

          <svg
            ref={svgRef}
            viewBox="0 0 760 340"
            className="w-full h-[320px] rounded bg-slate-950 border border-slate-900"
            role="img"
            aria-label={`D3 Neutron virtual network topology for ${activeTenant.tenantName}`}
          />
        </div>

        {/* Right 4 Cols: Selected Neutron Entity & MTU Inspector */}
        {selectedNode && (
          <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="pb-2.5 border-b border-slate-800">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold font-mono text-slate-100">
                    {selectedNode.label}
                  </span>
                  <span
                    className={`text-[11px] font-mono font-bold ${
                      selectedNode.configuredMtu !== selectedNode.expectedMtu
                        ? 'text-rose-300'
                        : 'text-emerald-300'
                    }`}
                  >
                    {selectedNode.configuredMtu !== selectedNode.expectedMtu
                      ? 'MTU MISMATCH'
                      : 'MTU ALIGNED'}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                  {selectedNode.kind.toUpperCase()} · {selectedNode.neutronUuid}
                </div>
              </div>

              <div className="space-y-2 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-400">Address / MAC</span>
                  <span className="text-slate-200 tabular-nums text-right">
                    {selectedNode.cidrOrIp}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-400">Encapsulation</span>
                  <span className="text-cyan-300">{selectedNode.encap}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-400">Configured MTU</span>
                  <span
                    className={`font-bold tabular-nums ${
                      selectedNode.configuredMtu !== selectedNode.expectedMtu
                        ? 'text-rose-300'
                        : 'text-emerald-300'
                    }`}
                  >
                    {selectedNode.configuredMtu} bytes
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-400">Expected Overlay MTU</span>
                  <span className="text-slate-100 font-semibold tabular-nums">
                    {selectedNode.expectedMtu} bytes
                  </span>
                </div>
              </div>

              {selectedNode.configuredMtu !== selectedNode.expectedMtu ? (
                <div className="p-2.5 rounded-md bg-rose-950/30 border border-rose-700/60 text-xs text-rose-100 space-y-1">
                  <div className="font-semibold flex items-center gap-1.5 text-rose-200">
                    <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                    <span>
                      MTU Delta:{' '}
                      {Math.abs(selectedNode.configuredMtu - selectedNode.expectedMtu)} bytes
                    </span>
                  </div>
                  <p className="text-[11px] text-rose-100/85 leading-relaxed">
                    {selectedNode.detail}
                  </p>
                </div>
              ) : (
                <p className="text-xs text-slate-400 leading-relaxed">{selectedNode.detail}</p>
              )}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-800">
              <code className="block p-2 rounded bg-slate-900 border border-slate-800 text-[10.5px] font-mono text-slate-300 break-all">
                openstack network set --mtu {selectedNode.expectedMtu} {selectedNode.neutronUuid}
              </code>

              {selectedNode.configuredMtu !== selectedNode.expectedMtu && (
                <button
                  type="button"
                  onClick={() => handleAlignNodeMtu(selectedNode)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Align MTU to {selectedNode.expectedMtu}B</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
