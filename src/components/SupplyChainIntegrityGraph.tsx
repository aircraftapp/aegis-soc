import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Network,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Globe,
  Cpu,
  CheckCircle2,
  ArrowUpRight,
  Flag,
} from 'lucide-react';
import type { RackApplianceRecord } from './PhysicalHardwareAuditView';

export type Nis2SupplyRiskTier = 'HIGH_RISK' | 'ELEVATED' | 'SOVEREIGN_LOW';

interface ComponentNodeSpec {
  id: string;
  label: string;
  category: 'Silicon / ASIC' | 'BMC / Baseboard' | 'Crypto / HSM' | 'Bootloader / UEFI' | 'Optical NIC';
  vendorId: string;
  riskTier: Nis2SupplyRiskTier;
  nis2Finding: string;
}

interface VendorRegionSpec {
  id: string;
  vendorName: string;
  region: string;
  countryCode: string;
  riskTier: Nis2SupplyRiskTier;
  nis2FlagReason: string;
  sovereignAlternative: string;
}

interface GraphFlowLink {
  id: string;
  applianceId: string;
  componentId: string;
  vendorId: string;
  riskTier: Nis2SupplyRiskTier;
}

const VENDOR_REGIONS: VendorRegionSpec[] = [
  {
    id: 'vr-cn-subtier',
    vendorName: 'Sub-Tier ODM / ROMMON Fab',
    region: 'Shenzhen / Non-EU Transit Tier',
    countryCode: 'CN',
    riskTier: 'HIGH_RISK',
    nis2FlagReason:
      'Flagged HIGH-RISK under EU NIS2 Art. 21(2)(d) & EU 5G/ICT Toolbox: opaque sub-tier bootloader assembly & high-risk jurisdiction supply chain exposure.',
    sovereignAlternative: 'Migrate to EU-audited Stormshield SN6100 or OpenBSD Coreboot bare-metal.',
  },
  {
    id: 'vr-us-cloudact',
    vendorName: 'US Proprietary NGFW Silicon',
    region: 'California, US (CLOUD Act Scope)',
    countryCode: 'US',
    riskTier: 'HIGH_RISK',
    nis2FlagReason:
      'Flagged HIGH-RISK in current NIS2/SecNumCloud audit: closed-source firmware signing keys & non-EU extraterritorial legal scope paired with active CISA KEV advisories.',
    sovereignAlternative: 'Transition perimeter tier to ANSSI-qualified Stormshield or sovereign eBPF cluster.',
  },
  {
    id: 'vr-tw-fab',
    vendorName: 'TSMC / ASPEED BMC Foundry',
    region: 'Hsinchu, Taiwan (Single-Fab)',
    countryCode: 'TW',
    riskTier: 'ELEVATED',
    nis2FlagReason:
      'Elevated geopolitical & single-foundry concentration risk noted under NIS2 Art. 21(2)(d); OpenBMC signed attestation mitigates firmware tamper risk.',
    sovereignAlternative: 'Maintain dual-sourced European spare stock & enforce cryptographic TPM PCR attestation.',
  },
  {
    id: 'vr-il-npu',
    vendorName: 'Check Point / Maestro Fabric',
    region: 'Tel Aviv / EU Assembly',
    countryCode: 'IL',
    riskTier: 'ELEVATED',
    nis2FlagReason:
      'Elevated cross-border support dependency; EU GDPR adequacy verified, requires contractual 24h CSIRT vulnerability disclosure addendum.',
    sovereignAlternative: 'Enforce EU-hosted Maestro management plane & sovereign HSM key custody.',
  },
  {
    id: 'vr-eu-nl',
    vendorName: 'Deciso B.V. Sovereign Hardware',
    region: 'Middelharnis, Netherlands (EU)',
    countryCode: 'NL',
    riskTier: 'SOVEREIGN_LOW',
    nis2FlagReason:
      'Compliant EU-27 hardware assembly & open-source auditable BSD firmware baseline verified for NIS2 essential entities.',
    sovereignAlternative: 'Retain as sovereign EU branch standard.',
  },
  {
    id: 'vr-eu-fr',
    vendorName: 'Open-Source HSM (Nitrokey NetHSM) / Stormshield / BullSequana',
    region: 'France (EU · ANSSI / SecNumCloud)',
    countryCode: 'FR',
    riskTier: 'SOVEREIGN_LOW',
    nis2FlagReason:
      'Fully compliant under French LPM, SecNumCloud v3.2, and EU NIS2 Art. 21(2)(d) with ANSSI-qualified sovereign cryptographic custody.',
    sovereignAlternative: 'Approved sovereign target architecture for high-risk migrations.',
  },
];

const COMPONENT_SPECS: ComponentNodeSpec[] = [
  {
    id: 'comp-rommon-odm',
    label: 'ROMMON & Sub-Tier Board',
    category: 'Bootloader / UEFI',
    vendorId: 'vr-cn-subtier',
    riskTier: 'HIGH_RISK',
    nis2Finding: 'Unsigned ROMMON hash drift & unverified sub-tier PCB provenance.',
  },
  {
    id: 'comp-np7-pan-asic',
    label: 'Proprietary NGFW ASIC & OS',
    category: 'Silicon / ASIC',
    vendorId: 'vr-us-cloudact',
    riskTier: 'HIGH_RISK',
    nis2Finding: 'Closed-source management firmware with recurring CISA KEV CVEs.',
  },
  {
    id: 'comp-aspeed-bmc',
    label: 'ASPEED AST2600 / OpenBMC',
    category: 'BMC / Baseboard',
    vendorId: 'vr-tw-fab',
    riskTier: 'ELEVATED',
    nis2Finding: 'Taiwan foundry concentration; mitigated via signed OpenBMC image.',
  },
  {
    id: 'comp-maestro-nic',
    label: 'Maestro 100G SmartNIC',
    category: 'Optical NIC',
    vendorId: 'vr-il-npu',
    riskTier: 'ELEVATED',
    nis2Finding: 'Non-EU R&D origin; EU-resident telemetry & signed firmware verified.',
  },
  {
    id: 'comp-deciso-eu',
    label: 'EU Open-Source BSD Board',
    category: 'BMC / Baseboard',
    vendorId: 'vr-eu-nl',
    riskTier: 'SOVEREIGN_LOW',
    nis2Finding: 'Auditable EU-assembled appliance with full CycloneDX SBOM.',
  },
  {
    id: 'comp-anssi-hsm',
    label: 'ANSSI Sovereign Crypto & Chassis',
    category: 'Crypto / HSM',
    vendorId: 'vr-eu-fr',
    riskTier: 'SOVEREIGN_LOW',
    nis2Finding: 'FIPS 140-3 L3 / ANSSI CSPN certified French sovereign root of trust.',
  },
];

function mapApplianceToComponents(appliance: RackApplianceRecord): string[] {
  const signature = `${appliance.vendor} ${appliance.hardwareModel} ${appliance.hostname}`.toLowerCase();
  if (signature.includes('cisco')) {
    return ['comp-rommon-odm', 'comp-np7-pan-asic'];
  }
  if (signature.includes('palo') || signature.includes('forti')) {
    return ['comp-np7-pan-asic', 'comp-aspeed-bmc'];
  }
  if (signature.includes('check point') || signature.includes('quantum')) {
    return ['comp-maestro-nic', 'comp-aspeed-bmc'];
  }
  if (signature.includes('stormshield') || signature.includes('thales')) {
    return ['comp-anssi-hsm'];
  }
  if (signature.includes('bullsequana') || signature.includes('outscale')) {
    return ['comp-anssi-hsm', 'comp-aspeed-bmc'];
  }
  if (signature.includes('deciso') || signature.includes('opnsense')) {
    return ['comp-deciso-eu'];
  }
  return ['comp-aspeed-bmc', 'comp-deciso-eu'];
}

function getRiskColor(tier: Nis2SupplyRiskTier): string {
  switch (tier) {
    case 'HIGH_RISK':
      return '#f43f5e';
    case 'ELEVATED':
      return '#f59e0b';
    case 'SOVEREIGN_LOW':
      return '#10b981';
  }
}

function getRiskLabel(tier: Nis2SupplyRiskTier): string {
  switch (tier) {
    case 'HIGH_RISK':
      return 'NIS2 High-Risk';
    case 'ELEVATED':
      return 'Elevated Watch';
    case 'SOVEREIGN_LOW':
      return 'EU Sovereign';
  }
}

interface SupplyChainIntegrityGraphProps {
  appliances: RackApplianceRecord[];
  selectedApplianceId: string;
  onSelectAppliance: (applianceId: string) => void;
  onFlagSupplyChainMitigation?: (summary: string, targetScope: string) => void;
}

export const SupplyChainIntegrityGraph: React.FC<SupplyChainIntegrityGraphProps> = ({
  appliances,
  selectedApplianceId,
  onSelectAppliance,
  onFlagSupplyChainMitigation,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [riskFilter, setRiskFilter] = useState<'ALL' | 'HIGH_RISK' | 'SOVEREIGN_LOW'>('ALL');
  const [focusedNode, setFocusedNode] = useState<{
    kind: 'appliance' | 'component' | 'vendor';
    id: string;
  } | null>(null);
  const [flaggedVendorIds, setFlaggedVendorIds] = useState<string[]>([]);

  const graphData = useMemo(() => {
    const visibleAppliances = appliances.slice(0, 10);
    const flows: GraphFlowLink[] = [];
    const applianceRiskMap = new Map<string, Nis2SupplyRiskTier>();

    visibleAppliances.forEach((app) => {
      const compIds = mapApplianceToComponents(app);
      let worst: Nis2SupplyRiskTier = 'SOVEREIGN_LOW';
      compIds.forEach((cid) => {
        const comp = COMPONENT_SPECS.find((c) => c.id === cid);
        if (!comp) return;
        const effectiveRisk: Nis2SupplyRiskTier =
          app.status === 'HASH_DRIFT' && comp.riskTier !== 'SOVEREIGN_LOW'
            ? 'HIGH_RISK'
            : comp.riskTier;
        if (effectiveRisk === 'HIGH_RISK') worst = 'HIGH_RISK';
        else if (effectiveRisk === 'ELEVATED' && worst === 'SOVEREIGN_LOW') worst = 'ELEVATED';

        flows.push({
          id: `${app.id}__${comp.id}__${comp.vendorId}`,
          applianceId: app.id,
          componentId: comp.id,
          vendorId: comp.vendorId,
          riskTier: effectiveRisk,
        });
      });
      applianceRiskMap.set(app.id, worst);
    });

    const filteredFlows = flows.filter((f) => {
      if (riskFilter === 'ALL') return true;
      return f.riskTier === riskFilter;
    });

    const highRiskApplianceIds = new Set(
      Array.from(applianceRiskMap.entries())
        .filter(([, tier]) => tier === 'HIGH_RISK')
        .map(([id]) => id)
    );

    const sovereignApplianceIds = new Set(
      Array.from(applianceRiskMap.entries())
        .filter(([, tier]) => tier === 'SOVEREIGN_LOW')
        .map(([id]) => id)
    );

    return {
      appliances: visibleAppliances,
      flows,
      filteredFlows,
      applianceRiskMap,
      highRiskCount: highRiskApplianceIds.size,
      sovereignCount: sovereignApplianceIds.size,
      flaggedRegionCount: VENDOR_REGIONS.filter((v) => v.riskTier === 'HIGH_RISK').length,
    };
  }, [appliances, riskFilter]);

  // Default focus to the highest-risk vendor/region if none clicked yet
  const activeFocus = useMemo(() => {
    if (focusedNode) return focusedNode;
    return { kind: 'vendor' as const, id: 'vr-cn-subtier' };
  }, [focusedNode]);

  // Render D3 3-Tier Provenance Flow Graph
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 820;
    const height = Math.max(360, graphData.appliances.length * 38 + 64);

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const colX = {
      appliance: 24,
      component: 300,
      vendor: 576,
    };
    const boxW = {
      appliance: 205,
      component: 200,
      vendor: 220,
    };

    // Column Headers
    const headers = [
      { x: colX.appliance, text: '1. RACK-MOUNTED APPLIANCES' },
      { x: colX.component, text: '2. CRITICAL SILICON & FIRMWARE' },
      { x: colX.vendor, text: '3. SOURCING VENDOR & NIS2 REGION' },
    ];
    headers.forEach((h) => {
      svg
        .append('text')
        .attr('x', h.x)
        .attr('y', 20)
        .attr('fill', '#94a3b8')
        .attr('font-size', '10px')
        .attr('font-family', 'ui-monospace, monospace')
        .attr('font-weight', '700')
        .text(h.text);
    });

    // Compute vertical coordinates for each tier
    const appPositions = new Map<string, { x: number; y: number; h: number }>();
    const appSpacing = (height - 56) / Math.max(1, graphData.appliances.length);
    graphData.appliances.forEach((app, idx) => {
      const y = 38 + idx * appSpacing + appSpacing / 2;
      appPositions.set(app.id, { x: colX.appliance, y, h: Math.min(28, appSpacing - 6) });
    });

    const compPositions = new Map<string, { x: number; y: number; h: number }>();
    const compSpacing = (height - 56) / COMPONENT_SPECS.length;
    COMPONENT_SPECS.forEach((comp, idx) => {
      const y = 38 + idx * compSpacing + compSpacing / 2;
      compPositions.set(comp.id, { x: colX.component, y, h: 36 });
    });

    const vendorPositions = new Map<string, { x: number; y: number; h: number }>();
    const vendorSpacing = (height - 56) / VENDOR_REGIONS.length;
    VENDOR_REGIONS.forEach((vr, idx) => {
      const y = 38 + idx * vendorSpacing + vendorSpacing / 2;
      vendorPositions.set(vr.id, { x: colX.vendor, y, h: 40 });
    });

    // Determine highlighted links based on activeFocus
    const isFlowHighlighted = (f: GraphFlowLink) => {
      if (activeFocus.kind === 'appliance') return f.applianceId === activeFocus.id;
      if (activeFocus.kind === 'component') return f.componentId === activeFocus.id;
      return f.vendorId === activeFocus.id;
    };

    const linkGen = d3
      .linkHorizontal<{ source: [number, number]; target: [number, number] }, [number, number]>()
      .x((d) => d[0])
      .y((d) => d[1]);

    const linkLayer = svg.append('g').attr('class', 'supply-links');

    // Tier 1 -> Tier 2 links
    graphData.filteredFlows.forEach((flow) => {
      const srcPos = appPositions.get(flow.applianceId);
      const dstPos = compPositions.get(flow.componentId);
      if (!srcPos || !dstPos) return;
      const hi = isFlowHighlighted(flow);
      const stroke = getRiskColor(flow.riskTier);

      linkLayer
        .append('path')
        .attr(
          'd',
          linkGen({
            source: [srcPos.x + boxW.appliance, srcPos.y],
            target: [dstPos.x, dstPos.y],
          }) || ''
        )
        .attr('fill', 'none')
        .attr('stroke', stroke)
        .attr('stroke-width', hi ? 2.6 : 1.35)
        .attr('stroke-opacity', hi ? 0.92 : 0.22);
    });

    // Tier 2 -> Tier 3 links (deduplicated by componentId -> vendorId)
    const compToVendorCounts = new Map<string, { flow: GraphFlowLink; count: number; hi: boolean }>();
    graphData.filteredFlows.forEach((flow) => {
      const key = `${flow.componentId}__${flow.vendorId}`;
      const existing = compToVendorCounts.get(key);
      const hi = isFlowHighlighted(flow);
      if (existing) {
        existing.count += 1;
        existing.hi = existing.hi || hi;
      } else {
        compToVendorCounts.set(key, { flow, count: 1, hi });
      }
    });

    compToVendorCounts.forEach(({ flow, count, hi }) => {
      const srcPos = compPositions.get(flow.componentId);
      const dstPos = vendorPositions.get(flow.vendorId);
      if (!srcPos || !dstPos) return;
      const stroke = getRiskColor(flow.riskTier);

      linkLayer
        .append('path')
        .attr(
          'd',
          linkGen({
            source: [srcPos.x + boxW.component, srcPos.y],
            target: [dstPos.x, dstPos.y],
          }) || ''
        )
        .attr('fill', 'none')
        .attr('stroke', stroke)
        .attr('stroke-width', hi ? Math.min(5, 1.8 + count * 0.7) : Math.min(3.5, 1.1 + count * 0.4))
        .attr('stroke-opacity', hi ? 0.92 : 0.25);
    });

    // Draw Tier 1: Appliance Nodes
    const appLayer = svg.append('g');
    graphData.appliances.forEach((app) => {
      const pos = appPositions.get(app.id);
      if (!pos) return;
      const tier = graphData.applianceRiskMap.get(app.id) || 'SOVEREIGN_LOW';
      const color = getRiskColor(tier);
      const isFocused = activeFocus.kind === 'appliance' && activeFocus.id === app.id;
      const isLinked = graphData.filteredFlows.some(
        (f) => f.applianceId === app.id && isFlowHighlighted(f)
      );
      const hasAnyFiltered = graphData.filteredFlows.some((f) => f.applianceId === app.id);

      const g = appLayer
        .append('g')
        .attr('transform', `translate(${pos.x}, ${pos.y - pos.h / 2})`)
        .style('cursor', 'pointer')
        .attr('opacity', hasAnyFiltered ? (isFocused || isLinked ? 1 : 0.52) : 0.2)
        .on('click', () => {
          setFocusedNode({ kind: 'appliance', id: app.id });
          onSelectAppliance(app.id);
        });

      g.append('rect')
        .attr('width', boxW.appliance)
        .attr('height', pos.h)
        .attr('rx', 6)
        .attr('fill', isFocused || selectedApplianceId === app.id ? '#0f172a' : '#020617')
        .attr('stroke', isFocused ? '#22d3ee' : color)
        .attr('stroke-width', isFocused ? 2 : 1.1);

      g.append('circle')
        .attr('cx', 11)
        .attr('cy', pos.h / 2)
        .attr('r', 3.5)
        .attr('fill', color);

      g.append('text')
        .attr('x', 21)
        .attr('y', pos.h / 2 + 3.5)
        .attr('fill', '#f1f5f9')
        .attr('font-size', '10.5px')
        .attr('font-family', 'ui-monospace, monospace')
        .attr('font-weight', '600')
        .text(app.hostname.length > 22 ? `${app.hostname.slice(0, 21)}…` : app.hostname);
    });

    // Draw Tier 2: Component Nodes
    const compLayer = svg.append('g');
    COMPONENT_SPECS.forEach((comp) => {
      const pos = compPositions.get(comp.id);
      if (!pos) return;
      const color = getRiskColor(comp.riskTier);
      const isFocused = activeFocus.kind === 'component' && activeFocus.id === comp.id;
      const isLinked = graphData.filteredFlows.some(
        (f) => f.componentId === comp.id && isFlowHighlighted(f)
      );
      const hasAnyFiltered = graphData.filteredFlows.some((f) => f.componentId === comp.id);

      const g = compLayer
        .append('g')
        .attr('transform', `translate(${pos.x}, ${pos.y - pos.h / 2})`)
        .style('cursor', 'pointer')
        .attr('opacity', hasAnyFiltered ? (isFocused || isLinked ? 1 : 0.5) : 0.2)
        .on('click', () => setFocusedNode({ kind: 'component', id: comp.id }));

      g.append('rect')
        .attr('width', boxW.component)
        .attr('height', pos.h)
        .attr('rx', 6)
        .attr('fill', '#020617')
        .attr('stroke', isFocused ? '#22d3ee' : color)
        .attr('stroke-width', isFocused ? 2 : 1.1);

      g.append('text')
        .attr('x', 10)
        .attr('y', 15)
        .attr('fill', '#f8fafc')
        .attr('font-size', '10px')
        .attr('font-weight', '600')
        .text(comp.label);

      g.append('text')
        .attr('x', 10)
        .attr('y', 28)
        .attr('fill', color)
        .attr('font-size', '9px')
        .attr('font-family', 'ui-monospace, monospace')
        .text(`${comp.category} · ${getRiskLabel(comp.riskTier)}`);
    });

    // Draw Tier 3: Vendor & Region Nodes
    const vendorLayer = svg.append('g');
    VENDOR_REGIONS.forEach((vr) => {
      const pos = vendorPositions.get(vr.id);
      if (!pos) return;
      const color = getRiskColor(vr.riskTier);
      const isFocused = activeFocus.kind === 'vendor' && activeFocus.id === vr.id;
      const dependentCount = new Set(
        graphData.flows.filter((f) => f.vendorId === vr.id).map((f) => f.applianceId)
      ).size;
      const hasAnyFiltered = graphData.filteredFlows.some((f) => f.vendorId === vr.id);

      const g = vendorLayer
        .append('g')
        .attr('transform', `translate(${pos.x}, ${pos.y - pos.h / 2})`)
        .style('cursor', 'pointer')
        .attr('opacity', hasAnyFiltered ? (isFocused ? 1 : 0.8) : 0.22)
        .on('click', () => setFocusedNode({ kind: 'vendor', id: vr.id }));

      g.append('rect')
        .attr('width', boxW.vendor)
        .attr('height', pos.h)
        .attr('rx', 6)
        .attr('fill', vr.riskTier === 'HIGH_RISK' ? '#1f0a12' : '#020617')
        .attr('stroke', isFocused ? '#22d3ee' : color)
        .attr('stroke-width', isFocused ? 2.2 : 1.2);

      g.append('text')
        .attr('x', 10)
        .attr('y', 16)
        .attr('fill', '#f8fafc')
        .attr('font-size', '10px')
        .attr('font-weight', '700')
        .text(`[${vr.countryCode}] ${vr.vendorName.slice(0, 22)}`);

      g.append('text')
        .attr('x', 10)
        .attr('y', 30)
        .attr('fill', color)
        .attr('font-size', '9px')
        .attr('font-family', 'ui-monospace, monospace')
        .text(`${vr.region.slice(0, 22)} · ${dependentCount} unit(s)`);
    });
  }, [graphData, activeFocus, selectedApplianceId, onSelectAppliance]);

  // Inspector detail computation for focused node
  const inspection = useMemo(() => {
    if (activeFocus.kind === 'vendor') {
      const vr = VENDOR_REGIONS.find((v) => v.id === activeFocus.id) || VENDOR_REGIONS[0];
      const impactedIds = Array.from(
        new Set(graphData.flows.filter((f) => f.vendorId === vr.id).map((f) => f.applianceId))
      );
      const impactedAppliances = graphData.appliances.filter((a) => impactedIds.includes(a.id));
      return {
        kind: 'vendor' as const,
        title: `${vr.vendorName} (${vr.countryCode})`,
        subtitle: vr.region,
        riskTier: vr.riskTier,
        rationale: vr.nis2FlagReason,
        action: vr.sovereignAlternative,
        impactedAppliances,
        vendorId: vr.id,
      };
    }
    if (activeFocus.kind === 'component') {
      const comp = COMPONENT_SPECS.find((c) => c.id === activeFocus.id) || COMPONENT_SPECS[0];
      const vr = VENDOR_REGIONS.find((v) => v.id === comp.vendorId) || VENDOR_REGIONS[0];
      const impactedIds = Array.from(
        new Set(graphData.flows.filter((f) => f.componentId === comp.id).map((f) => f.applianceId))
      );
      const impactedAppliances = graphData.appliances.filter((a) => impactedIds.includes(a.id));
      return {
        kind: 'component' as const,
        title: comp.label,
        subtitle: `${comp.category} · Sourced via ${vr.region}`,
        riskTier: comp.riskTier,
        rationale: `${comp.nis2Finding} ${vr.nis2FlagReason}`,
        action: vr.sovereignAlternative,
        impactedAppliances,
        vendorId: vr.id,
      };
    }
    const app =
      graphData.appliances.find((a) => a.id === activeFocus.id) || graphData.appliances[0];
    const appFlows = graphData.flows.filter((f) => f.applianceId === app.id);
    const worstTier = graphData.applianceRiskMap.get(app.id) || 'SOVEREIGN_LOW';
    const vendors = Array.from(new Set(appFlows.map((f) => f.vendorId)))
      .map((vid) => VENDOR_REGIONS.find((v) => v.id === vid))
      .filter((v): v is VendorRegionSpec => Boolean(v));
    const primaryVendor = vendors.find((v) => v.riskTier === worstTier) || vendors[0] || VENDOR_REGIONS[0];

    return {
      kind: 'appliance' as const,
      title: app.hostname,
      subtitle: `${app.hardwareModel} · ${app.datacenterCage} ${app.rackUnit}`,
      riskTier: worstTier,
      rationale: primaryVendor.nis2FlagReason,
      action: primaryVendor.sovereignAlternative,
      impactedAppliances: [app],
      vendorId: primaryVendor.id,
    };
  }, [activeFocus, graphData]);

  const handleFlagDualSourcing = () => {
    if (flaggedVendorIds.includes(inspection.vendorId)) return;
    setFlaggedVendorIds((prev) => [...prev, inspection.vendorId]);
    onFlagSupplyChainMitigation?.(
      `NIS2 Art. 21(2)(d) supply chain mitigation flagged for ${inspection.title}: ${inspection.impactedAppliances.length} rack appliance(s) queued for EU sovereign dual-sourcing.`,
      inspection.title
    );
  };

  const isAlreadyFlagged = flaggedVendorIds.includes(inspection.vendorId);

  return (
    <section
      aria-label="Supply Chain Integrity Graph"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
            <Network className="w-4 h-4" />
            <span>D3 Provenance Flow · EU NIS2 Art. 21(2)(d) Supply Chain Audit</span>
          </div>
          <h2 className="text-lg font-semibold text-white mt-1">
            Supply Chain Integrity Graph
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Maps rack-mounted appliances to upstream silicon, BMC/ROMMON firmware, and geographic
            sourcing regions flagged as high-risk in the active NIS2 audit.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="Filter supply chain graph by NIS2 risk tier"
            className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs"
          >
            {(
              [
                { id: 'ALL', label: 'All Sourcing' },
                { id: 'HIGH_RISK', label: 'NIS2 High-Risk Only' },
                { id: 'SOVEREIGN_LOW', label: 'EU Sovereign Only' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setRiskFilter(opt.id)}
                className={`px-2.5 py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                  riskFilter === opt.id
                    ? opt.id === 'HIGH_RISK'
                      ? 'bg-rose-500/20 text-rose-200 border border-rose-500/40'
                      : 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            NIS2 High-Risk Appliances
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-rose-400">
              {graphData.highRiskCount}
            </span>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              / {graphData.appliances.length} racks
            </span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Flagged High-Risk Regions
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-amber-400">
              {graphData.flaggedRegionCount}
            </span>
            <span className="text-[11px] font-mono text-amber-300/90">CN Sub-Tier · US CLOUD Act</span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            EU Sovereign-Verified Units
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
              {graphData.sovereignCount}
            </span>
            <span className="text-[11px] font-mono text-emerald-300/90">FR / NL Provenance</span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Mapped Component Flows
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-cyan-400">
              {graphData.filteredFlows.length}
            </span>
            <span className="text-[11px] font-mono text-slate-400">CycloneDX / SPDX</span>
          </div>
        </div>
      </div>

      {/* Main Split: D3 Provenance SVG + NIS2 Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-3 overflow-x-auto">
          <svg
            ref={svgRef}
            className="w-full min-w-[700px] h-auto block select-none"
            role="img"
            aria-label="D3 Supply Chain Integrity Graph linking rack-mounted appliances to components and NIS2 risk-classified sourcing regions"
          />

          <div className="mt-2 pt-2.5 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-[11px] text-slate-400 px-1">
            <div className="flex items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500" />
                <span>NIS2 High-Risk Dependency</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
                <span>Elevated Concentration</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                <span>EU Sovereign Verified</span>
              </span>
            </div>
            <span className="font-mono text-[10px] text-slate-500">
              Click any appliance, silicon node, or region to trace dependencies
            </span>
          </div>
        </div>

        {/* Right-Hand Provenance & NIS2 Risk Inspector */}
        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
            <div className="min-w-0">
              <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 flex items-center gap-1.5">
                {inspection.kind === 'vendor' ? (
                  <Globe className="w-3.5 h-3.5" />
                ) : (
                  <Cpu className="w-3.5 h-3.5" />
                )}
                <span>Selected Provenance Node</span>
              </div>
              <h3 className="text-sm font-semibold text-white mt-0.5 truncate">
                {inspection.title}
              </h3>
              <p className="text-[11px] text-slate-400 truncate mt-0.5">{inspection.subtitle}</p>
            </div>

            <span
              className={`text-[10px] font-mono font-bold uppercase shrink-0 ${
                inspection.riskTier === 'HIGH_RISK'
                  ? 'text-rose-400'
                  : inspection.riskTier === 'ELEVATED'
                    ? 'text-amber-400'
                    : 'text-emerald-400'
              }`}
            >
              {getRiskLabel(inspection.riskTier)}
            </span>
          </div>

          <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-2 text-xs">
            <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-slate-400">
              {inspection.riskTier === 'HIGH_RISK' ? (
                <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
              ) : inspection.riskTier === 'ELEVATED' ? (
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              )}
              <span>NIS2 Audit Assessment</span>
            </div>
            <p className="text-slate-200 leading-relaxed">{inspection.rationale}</p>
            <div className="pt-2 border-t border-slate-800">
              <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400">
                Sovereign Remediation Path
              </div>
              <p className="text-slate-300 mt-0.5">{inspection.action}</p>
            </div>
          </div>

          {/* Dependent Appliances List */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span>Dependent Rack Appliances</span>
              <span className="tabular-nums text-slate-300">
                {inspection.impactedAppliances.length} unit(s)
              </span>
            </div>
            <div className="space-y-1.5 max-h-[145px] overflow-y-auto pr-1">
              {inspection.impactedAppliances.map((app) => (
                <button
                  key={app.id}
                  type="button"
                  onClick={() => onSelectAppliance(app.id)}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 flex items-center justify-between gap-2 text-left transition-colors cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-mono font-semibold text-slate-100 truncate">
                      {app.hostname}
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">
                      {app.datacenterCage} · {app.rackUnit} · {app.hardwareModel}
                    </div>
                  </div>
                  <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                </button>
              ))}
            </div>
          </div>

          {inspection.riskTier !== 'SOVEREIGN_LOW' ? (
            <button
              type="button"
              disabled={isAlreadyFlagged}
              onClick={handleFlagDualSourcing}
              className={`w-full py-2 px-3 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                isAlreadyFlagged
                  ? 'bg-emerald-950/60 border border-emerald-700 text-emerald-300 cursor-default'
                  : 'bg-rose-600 hover:bg-rose-500 text-white'
              }`}
            >
              {isAlreadyFlagged ? (
                <>
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Logged for EU Sovereign Dual-Sourcing</span>
                </>
              ) : (
                <>
                  <Flag className="w-3.5 h-3.5" />
                  <span>Flag Vendor for NIS2 Dual-Sourcing Audit</span>
                </>
              )}
            </button>
          ) : (
            <div className="w-full py-2 px-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs font-medium flex items-center justify-center gap-1.5">
              <CheckCircle2 className="w-4 h-4" />
              <span>Verified EU Sovereign Component Provenance</span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
