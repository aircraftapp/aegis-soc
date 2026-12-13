import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileDown,
  Globe,
  Loader2,
  Pause,
  Play,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import {
  INITIAL_RPKI_INVALID_ANNOUNCEMENTS,
  RpkiInvalidAnnouncement,
  RpkiRouteMapRejectionRequest,
  buildRpkiRouteMapRejectionRequest,
} from './RpkiHijackAlertCenter';
import {
  DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG,
  INITIAL_HIGH_RISK_EE_SEA_ASNS,
  matchHighRiskRegionalAsn,
} from '../data/asnGeofencingCatalog';
import {
  ExecutiveBriefingTheme,
  exportTopologyAndRpkiVectorPdf,
} from '../utils/exportTopologyVectorPdf';

interface ValidBgpAnnouncement {
  id: string;
  prefix: string;
  region: 'EMEA' | 'APAC' | 'AMER';
  peeringPoint: string;
  originAsn: number;
  expectedRoaAsn: number;
  bgpMonitorNode: string;
  asnPath: { asn: number; org: string; highRisk?: boolean }[];
}

interface UnifiedBgpRoute {
  id: string;
  prefix: string;
  region: 'EMEA' | 'APAC' | 'AMER';
  peeringPoint: string;
  originAsn: number;
  expectedRoaAsn: number;
  bgpMonitorNode: string;
  rpkiStatus: 'VALID' | 'INVALID';
  violationReason?: RpkiInvalidAnnouncement['violationReason'];
  detectedAtUtc?: string;
  targetFirewallId?: string;
  asnPath: { asn: number; org: string; highRisk?: boolean }[];
  rawInvalid?: RpkiInvalidAnnouncement;
}

const VALID_BGP_BASELINE_ROUTES: ValidBgpAnnouncement[] = [
  {
    id: 'rpki-val-01',
    prefix: '194.26.135.0/24',
    region: 'EMEA',
    peeringPoint: 'LINX London LON1',
    originAsn: 24940,
    expectedRoaAsn: 24940,
    bgpMonitorNode: 'bmp-lon-edge-01',
    asnPath: [
      { asn: 64512, org: 'AegisCore Edge' },
      { asn: 1299, org: 'Arelion Transit' },
      { asn: 5459, org: 'LINX LON1 Core' },
      { asn: 24940, org: 'Hetzner Sovereign Cloud' },
    ],
  },
  {
    id: 'rpki-val-02',
    prefix: '202.166.192.0/22',
    region: 'APAC',
    peeringPoint: 'BBIX Tokyo TY2',
    originAsn: 4775,
    expectedRoaAsn: 4775,
    bgpMonitorNode: 'bmp-tyo-edge-01',
    asnPath: [
      { asn: 64512, org: 'AegisCore Edge' },
      { asn: 2914, org: 'NTT Global' },
      { asn: 2516, org: 'KDDI Tokyo IX' },
      { asn: 4775, org: 'APAC Sovereign Core' },
    ],
  },
  {
    id: 'rpki-val-03',
    prefix: '199.19.112.0/24',
    region: 'AMER',
    peeringPoint: 'CoreSite NY2 Direct',
    originAsn: 15169,
    expectedRoaAsn: 15169,
    bgpMonitorNode: 'bmp-nyc-edge-01',
    asnPath: [
      { asn: 64512, org: 'AegisCore Edge' },
      { asn: 3356, org: 'Lumen Transit' },
      { asn: 11164, org: 'NY2 Direct Peer' },
      { asn: 15169, org: 'Verified Cloud Origin' },
    ],
  },
];

interface TopologyRpkiBgpOverlayD3Props {
  activeRpkiRejections: RpkiRouteMapRejectionRequest[];
  onInitiateRpkiRouteMapRejection: (req: RpkiRouteMapRejectionRequest) => void;
  onAutoBlockGeoAsn?: (req: RpkiRouteMapRejectionRequest) => void;
  getPrimaryTopologySvg?: () => SVGSVGElement | null;
  activeTopologyLabel?: string;
  firewallFleetCount?: number;
  defaultExpanded?: boolean;
}

export const TopologyRpkiBgpOverlayD3: React.FC<TopologyRpkiBgpOverlayD3Props> = ({
  activeRpkiRejections,
  onInitiateRpkiRouteMapRejection,
  onAutoBlockGeoAsn,
  getPrimaryTopologySvg,
  activeTopologyLabel = 'Global Network Topology & Real-Time Threat Density Heatmap',
  firewallFleetCount = 8,
  defaultExpanded = true,
}) => {
  const [isExpanded, setIsExpanded] = useState(defaultExpanded);
  const [regionFilter, setRegionFilter] = useState<'ALL' | 'EMEA' | 'APAC' | 'AMER'>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'INVALID' | 'VALID'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [liveBmpEnabled, setLiveBmpEnabled] = useState(true);
  const [autoBlockEeSeaEnabled, setAutoBlockEeSeaEnabled] = useState(true);
  const [autoBlockedIds, setAutoBlockedIds] = useState<string[]>([]);
  const [pdfTheme, setPdfTheme] = useState<ExecutiveBriefingTheme>('executive_dark');
  const [isExportingPdf, setIsExportingPdf] = useState(false);
  const [pdfExportNotice, setPdfExportNotice] = useState<string | null>(null);
  const [selectedTtlHours, setSelectedTtlHours] = useState<number>(4);
  const [showCliPreview, setShowCliPreview] = useState<boolean>(false);
  const [hoveredNodeInfo, setHoveredNodeInfo] = useState<{
    label: string;
    subLabel: string;
    highRisk: boolean;
    invalid: boolean;
    mitigated: boolean;
  } | null>(null);
  const [invalidAnnouncements, setInvalidAnnouncements] = useState<RpkiInvalidAnnouncement[]>(
    INITIAL_RPKI_INVALID_ANNOUNCEMENTS
  );
  const [selectedRouteId, setSelectedRouteId] = useState<string>(
    INITIAL_RPKI_INVALID_ANNOUNCEMENTS[0].id
  );
  const [svgWidth, setSvgWidth] = useState<number>(760);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const autoBlockedProcessedRef = useRef<Set<string>>(new Set());

  const rejectedIds = useMemo(
    () => new Set(activeRpkiRejections.map((r) => r.alertId)),
    [activeRpkiRejections]
  );

  const allRoutes: UnifiedBgpRoute[] = useMemo(() => {
    const invalids: UnifiedBgpRoute[] = invalidAnnouncements.map((ann) => ({
      id: ann.id,
      prefix: ann.prefix,
      region: ann.region,
      peeringPoint: ann.peeringPoint,
      originAsn: ann.originAsn,
      expectedRoaAsn: ann.expectedRoaAsn,
      bgpMonitorNode: ann.bgpMonitorNode,
      rpkiStatus: 'INVALID',
      violationReason: ann.violationReason,
      detectedAtUtc: ann.detectedAtUtc,
      targetFirewallId: ann.targetFirewallId,
      asnPath: ann.asnPath,
      rawInvalid: ann,
    }));

    const valids: UnifiedBgpRoute[] = VALID_BGP_BASELINE_ROUTES.map((v) => ({
      ...v,
      rpkiStatus: 'VALID',
    }));

    return [...invalids, ...valids];
  }, [invalidAnnouncements]);

  const visibleRoutes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return allRoutes.filter((route) => {
      const matchesRegion = regionFilter === 'ALL' || route.region === regionFilter;
      const matchesStatus = statusFilter === 'ALL' || route.rpkiStatus === statusFilter;
      const matchesSearch =
        !q ||
        route.prefix.toLowerCase().includes(q) ||
        route.peeringPoint.toLowerCase().includes(q) ||
        `as${route.originAsn}`.includes(q) ||
        String(route.originAsn).includes(q) ||
        route.asnPath.some(
          (hop) => `as${hop.asn}`.includes(q) || hop.org.toLowerCase().includes(q)
        );
      return matchesRegion && matchesStatus && matchesSearch;
    });
  }, [allRoutes, regionFilter, statusFilter, searchQuery]);

  const selectedRoute = useMemo(() => {
    return (
      visibleRoutes.find((r) => r.id === selectedRouteId) ||
      visibleRoutes.find((r) => r.rpkiStatus === 'INVALID') ||
      visibleRoutes[0] ||
      null
    );
  }, [visibleRoutes, selectedRouteId]);

  const unmitigatedInvalidCount = useMemo(() => {
    return invalidAnnouncements.filter((a) => !rejectedIds.has(a.id)).length;
  }, [invalidAnnouncements, rejectedIds]);

  const handleInjectSimulatedHijack = useCallback(() => {
    setInvalidAnnouncements((prev) => {
      const nextIdx = prev.length + 1;
      const regionalScenarios: Array<{
        region: 'EMEA' | 'APAC' | 'AMER';
        prefix: string;
        ixp: string;
        ixpAsn: number;
        originAsn: number;
        originOrg: string;
        bmp: string;
        exp: number;
        fwId: string;
      }> = [
        {
          region: 'EMEA',
          prefix: `185.220.${101 + (nextIdx % 20)}.0/24`,
          ixp: 'MSK-IX / Eastern Europe High-Risk Transit',
          ixpAsn: 8631,
          originAsn: 49505,
          originOrg: 'AS49505 Selectel RU (Eastern Europe High-Risk)',
          bmp: 'bmp-fra-edge-02',
          exp: 3320,
          fwId: 'fw-openbsd-01',
        },
        {
          region: 'APAC',
          prefix: `103.112.${16 + (nextIdx % 20)}.0/24`,
          ixp: 'SGIX / Southeast Asia Offshore Relay',
          ixpAsn: 4635,
          originAsn: 131445,
          originOrg: 'AS131445 Mekong Offshore KH (SEA High-Risk)',
          bmp: 'bmp-sin-edge-01',
          exp: 4775,
          fwId: 'fw-linux-ebpf-01',
        },
        {
          region: 'EMEA',
          prefix: `45.154.${200 + (nextIdx % 50)}.0/24`,
          ixp: 'DE-CIX / Eastern Europe Bulletproof Corridor',
          ixpAsn: 34307,
          originAsn: 44477,
          originOrg: 'AS44477 Stark Industries MD (Eastern Europe High-Risk)',
          bmp: 'bmp-rtm-edge-04',
          exp: 24940,
          fwId: 'fw-openbsd-01',
        },
        {
          region: 'APAC',
          prefix: `113.161.${72 + (nextIdx % 30)}.0/24`,
          ixp: 'VNIX / Southeast Asia Botnet Transit',
          ixpAsn: 45899,
          originAsn: 45899,
          originOrg: 'AS45899 VNPT Broadband VN (SEA High-Risk)',
          bmp: 'bmp-hkg-edge-02',
          exp: 4775,
          fwId: 'fw-linux-ebpf-01',
        },
        {
          region: 'AMER',
          prefix: `45.142.${110 + (nextIdx * 7) % 120}.0/24`,
          ixp: 'Any2 California High-Risk Peer',
          ixpAsn: 12179,
          originAsn: 204915 + nextIdx,
          originOrg: `Rogue Origin AS${204915 + nextIdx}`,
          bmp: 'bmp-lax-edge-03',
          exp: 15169,
          fwId: 'fw-freebsd-01',
        },
      ];
      const sc = regionalScenarios[nextIdx % regionalScenarios.length];
      const simulated: RpkiInvalidAnnouncement = {
        id: `rpki-inv-live-${Date.now().toString(36)}-${nextIdx}`,
        prefix: sc.prefix,
        region: sc.region,
        peeringPoint: sc.ixp,
        originAsn: sc.originAsn,
        expectedRoaAsn: sc.exp,
        violationReason: nextIdx % 2 === 0 ? 'Invalid Origin ASN' : 'Sub-Prefix Hijack',
        bgpMonitorNode: sc.bmp,
        detectedAtUtc: new Date().toISOString(),
        targetFirewallId: sc.fwId,
        asnPath: [
          { asn: 64512, org: 'AegisCore Edge' },
          { asn: 1299, org: 'Arelion Transit' },
          { asn: sc.ixpAsn, org: sc.ixp, highRisk: true },
          { asn: sc.originAsn, org: sc.originOrg, highRisk: true },
        ],
      };
      setSelectedRouteId(simulated.id);
      return [simulated, ...prev].slice(0, 10);
    });
  }, []);

  // Automatically block incoming RPKI-invalid announcements originating from or transiting high-risk EE/SEA ASNs
  useEffect(() => {
    if (!autoBlockEeSeaEnabled) return;
    const newlyMatched = invalidAnnouncements.filter((ann) => {
      if (rejectedIds.has(ann.id) || autoBlockedProcessedRef.current.has(ann.id)) return false;
      const pathAsns = [ann.originAsn, ...ann.asnPath.map((h) => h.asn)];
      return Boolean(matchHighRiskRegionalAsn(pathAsns, 'HIGH_AND_CRITICAL'));
    });

    if (newlyMatched.length === 0) return;

    newlyMatched.forEach((ann) => {
      autoBlockedProcessedRef.current.add(ann.id);
      const req = buildRpkiRouteMapRejectionRequest(ann, 24);
      if (onAutoBlockGeoAsn) {
        onAutoBlockGeoAsn(req);
      }
    });

    setAutoBlockedIds((prev) => Array.from(new Set([...newlyMatched.map((a) => a.id), ...prev])));
  }, [autoBlockEeSeaEnabled, invalidAnnouncements, rejectedIds, onAutoBlockGeoAsn]);

  const handleExportVectorPdf = async () => {
    setIsExportingPdf(true);
    setPdfExportNotice(null);
    try {
      const primaryTopologySvg = getPrimaryTopologySvg ? getPrimaryTopologySvg() : null;
      const autoBlockedSet = new Set(autoBlockedIds);
      const result = await exportTopologyAndRpkiVectorPdf({
        briefingTitle: 'Executive Network Topology, RPKI Trust & Regional ASN Geofencing Briefing',
        activeTopologyLabel,
        topologySvgElement: primaryTopologySvg,
        rpkiSvgElement: svgRef.current,
        routes: visibleRoutes.map((r) => ({
          prefix: r.prefix,
          region: r.region,
          originAsn: r.originAsn,
          expectedRoaAsn: r.expectedRoaAsn,
          peeringPoint: r.peeringPoint,
          rpkiStatus: r.rpkiStatus,
          mitigated: rejectedIds.has(r.id),
          autoBlockedByGeoAsn: autoBlockedSet.has(r.id),
          violationReason: r.violationReason,
        })),
        activeFiltersSummary: `Region: ${regionFilter} · RPKI Filter: ${statusFilter} · EE/SEA Auto-Block: ${autoBlockEeSeaEnabled ? 'ENABLED' : 'PAUSED'}`,
        firewallFleetCount,
        autoBlockConfig: {
          ...DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG,
          autoBlockEnabled: autoBlockEeSeaEnabled,
        },
        blockedAsns: INITIAL_HIGH_RISK_EE_SEA_ASNS.filter((a) => a.enabled),
        theme: pdfTheme,
      });
      setPdfExportNotice(
        `Exported ${result.filename} (${result.pageCount} vector pages · SHA-256 ${result.digest})`
      );
    } catch {
      setPdfExportNotice('Unable to render vector PDF briefing. Expand the RPKI overlay and retry.');
    } finally {
      setIsExportingPdf(false);
    }
  };

  // Periodic live BGP BMP stream simulation when active
  useEffect(() => {
    if (!isExpanded || !liveBmpEnabled) return;
    const timer = window.setInterval(() => {
      handleInjectSimulatedHijack();
    }, 35000);
    return () => window.clearInterval(timer);
  }, [isExpanded, liveBmpEnabled, handleInjectSimulatedHijack]);

  // Track responsive container width for D3 SVG
  useEffect(() => {
    if (!isExpanded || !containerRef.current) return;
    const el = containerRef.current;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          setSvgWidth(Math.max(580, Math.floor(entry.contentRect.width)));
        }
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [isExpanded]);

  // Render D3.js BGP Peer ASN & RPKI Prefix Graph
  useEffect(() => {
    if (!isExpanded || !svgRef.current) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const width = svgWidth;
    const height = Math.max(320, visibleRoutes.length * 48 + 70);
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    interface GraphNode {
      id: string;
      col: 0 | 1 | 2 | 3;
      label: string;
      subLabel: string;
      highRisk: boolean;
      invalid: boolean;
      mitigated: boolean;
      routeId?: string;
      x: number;
      y: number;
    }

    interface GraphLink {
      sourceId: string;
      targetId: string;
      routeId: string;
      invalid: boolean;
      mitigated: boolean;
    }

    const nodeMap = new Map<string, GraphNode>();
    const links: GraphLink[] = [];

    const colX: Record<0 | 1 | 2 | 3, number> = {
      0: Math.round(width * 0.1),
      1: Math.round(width * 0.33),
      2: Math.round(width * 0.59),
      3: Math.round(width * 0.85),
    };

    const ensureNode = (
      id: string,
      col: 0 | 1 | 2 | 3,
      label: string,
      subLabel: string,
      opts: { highRisk?: boolean; invalid?: boolean; mitigated?: boolean; routeId?: string } = {}
    ) => {
      const existing = nodeMap.get(id);
      if (existing) {
        if (opts.highRisk) existing.highRisk = true;
        if (opts.invalid) existing.invalid = true;
        return existing;
      }
      const created: GraphNode = {
        id,
        col,
        label,
        subLabel,
        highRisk: Boolean(opts.highRisk),
        invalid: Boolean(opts.invalid),
        mitigated: Boolean(opts.mitigated),
        routeId: opts.routeId,
        x: colX[col],
        y: 0,
      };
      nodeMap.set(id, created);
      return created;
    };

    visibleRoutes.forEach((route) => {
      const isInvalid = route.rpkiStatus === 'INVALID';
      const isMitigated = rejectedIds.has(route.id);

      const coreHop = route.asnPath[0] || { asn: 64512, org: 'AegisCore Edge' };
      const transitHop = route.asnPath[1] || { asn: 3356, org: 'Transit ASN' };
      const ixpHop = route.asnPath[2] || {
        asn: 6777,
        org: route.peeringPoint,
        highRisk: isInvalid,
      };
      const originHop = route.asnPath[route.asnPath.length - 1] || {
        asn: route.originAsn,
        org: `AS${route.originAsn}`,
        highRisk: isInvalid,
      };

      const n0 = ensureNode(`core-${coreHop.asn}`, 0, `AS${coreHop.asn}`, 'Sovereign Core');
      const n1 = ensureNode(`transit-${transitHop.asn}`, 1, `AS${transitHop.asn}`, transitHop.org);
      const n2 = ensureNode(
        `ixp-${ixpHop.asn}`,
        2,
        `AS${ixpHop.asn}`,
        route.peeringPoint.length > 22
          ? route.peeringPoint.slice(0, 22) + '…'
          : route.peeringPoint,
        { highRisk: Boolean(ixpHop.highRisk || isInvalid) }
      );
      const n3 = ensureNode(
        `prefix-${route.id}`,
        3,
        route.prefix,
        `Origin AS${originHop.asn} · ${isInvalid ? (isMitigated ? 'REJECTED' : 'INVALID') : 'VALID'}`,
        {
          highRisk: isInvalid,
          invalid: isInvalid,
          mitigated: isMitigated,
          routeId: route.id,
        }
      );

      links.push(
        { sourceId: n0.id, targetId: n1.id, routeId: route.id, invalid: isInvalid, mitigated: isMitigated },
        { sourceId: n1.id, targetId: n2.id, routeId: route.id, invalid: isInvalid, mitigated: isMitigated },
        { sourceId: n2.id, targetId: n3.id, routeId: route.id, invalid: isInvalid, mitigated: isMitigated }
      );
    });

    const padTop = 44;
    const padBottom = 26;
    const usableH = height - padTop - padBottom;

    ([0, 1, 2, 3] as const).forEach((col) => {
      const colNodes = Array.from(nodeMap.values()).filter((n) => n.col === col);
      const count = colNodes.length;
      colNodes.forEach((node, idx) => {
        node.y =
          count === 1
            ? padTop + usableH / 2
            : padTop + (idx * usableH) / Math.max(1, count - 1);
      });
    });

    const selectedId = selectedRoute?.id || '';
    const highlightedNodeIds = new Set<string>();
    links.forEach((l) => {
      if (l.routeId === selectedId) {
        highlightedNodeIds.add(l.sourceId);
        highlightedNodeIds.add(l.targetId);
      }
    });

    const headers = [
      { col: 0 as const, text: 'SOVEREIGN ASN' },
      { col: 1 as const, text: 'BGP TRANSIT PEERS' },
      { col: 2 as const, text: 'IXP / PEERING POINTS' },
      { col: 3 as const, text: 'PREFIX & RPKI STATUS' },
    ];

    svg
      .append('g')
      .selectAll('text')
      .data(headers)
      .join('text')
      .attr('x', (d) => colX[d.col])
      .attr('y', 18)
      .attr('text-anchor', 'middle')
      .attr('fill', '#64748b')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) => d.text);

    svg
      .append('g')
      .selectAll('line')
      .data([0, 1, 2, 3] as const)
      .join('line')
      .attr('x1', (col) => colX[col])
      .attr('x2', (col) => colX[col])
      .attr('y1', 26)
      .attr('y2', height - 10)
      .attr('stroke', '#1e293b')
      .attr('stroke-dasharray', '3 4')
      .attr('stroke-width', 1);

    const linkGenerator = d3
      .linkHorizontal<{ source: GraphNode; target: GraphNode }, GraphNode>()
      .x((d) => d.x)
      .y((d) => d.y);

    const resolvedLinks = links
      .map((l) => {
        const source = nodeMap.get(l.sourceId);
        const target = nodeMap.get(l.targetId);
        if (!source || !target) return null;
        return { ...l, source, target };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    const linkGroup = svg.append('g').attr('fill', 'none');

    linkGroup
      .selectAll('path')
      .data(resolvedLinks)
      .join('path')
      .attr('d', (d) => linkGenerator({ source: d.source, target: d.target }) || '')
      .attr('stroke', (d) => {
        if (d.routeId === selectedId) {
          if (d.invalid) return d.mitigated ? '#38bdf8' : '#f43f5e';
          return '#34d399';
        }
        if (d.invalid) return d.mitigated ? '#0ea5e9' : '#be123c';
        return '#10b981';
      })
      .attr('stroke-width', (d) => (d.routeId === selectedId ? 2.6 : 1.3))
      .attr('stroke-opacity', (d) => (d.routeId === selectedId ? 0.95 : 0.35))
      .attr('stroke-dasharray', (d) => (d.invalid && !d.mitigated ? '6 4' : 'none'))
      .style('cursor', 'pointer')
      .on('click', (_event, d) => {
        setSelectedRouteId(d.routeId);
      });

    const nodes = Array.from(nodeMap.values());
    const nodeGroup = svg
      .append('g')
      .selectAll('g')
      .data(nodes)
      .join('g')
      .attr('transform', (d) => `translate(${d.x},${d.y})`)
      .style('cursor', 'pointer')
      .on('mouseenter', (_event, d) => {
        setHoveredNodeInfo({
          label: d.label,
          subLabel: d.subLabel,
          highRisk: d.highRisk,
          invalid: d.invalid,
          mitigated: d.mitigated,
        });
      })
      .on('mouseleave', () => {
        setHoveredNodeInfo(null);
      })
      .on('click', (_event, d) => {
        if (d.routeId) {
          setSelectedRouteId(d.routeId);
          return;
        }
        const matchingLink = links.find(
          (l) => l.sourceId === d.id || l.targetId === d.id
        );
        if (matchingLink) setSelectedRouteId(matchingLink.routeId);
      });

    const boxW = (col: number) => (col === 3 ? 168 : col === 2 ? 152 : 126);
    const boxH = 34;

    nodeGroup
      .append('rect')
      .attr('x', (d) => -boxW(d.col) / 2)
      .attr('y', -boxH / 2)
      .attr('width', (d) => boxW(d.col))
      .attr('height', boxH)
      .attr('rx', 6)
      .attr('fill', (d) => {
        if (d.col === 3 && d.invalid) {
          return d.mitigated ? '#082f49' : '#4c0519';
        }
        if (d.col === 2 && d.highRisk) return '#451a03';
        if (highlightedNodeIds.has(d.id)) return '#0f172a';
        return '#020617';
      })
      .attr('stroke', (d) => {
        const isHi = highlightedNodeIds.has(d.id);
        if (d.col === 3 && d.invalid) {
          return d.mitigated ? '#38bdf8' : '#fb7185';
        }
        if (d.col === 2 && d.highRisk) return isHi ? '#fbbf24' : '#b45309';
        if (d.col === 0) return '#22d3ee';
        return isHi ? '#34d399' : '#334155';
      })
      .attr('stroke-width', (d) => (highlightedNodeIds.has(d.id) ? 2 : 1.2));

    nodeGroup
      .filter((d) => (d.col === 3 && d.invalid && !d.mitigated) || (d.col === 2 && d.highRisk))
      .append('circle')
      .attr('cx', (d) => boxW(d.col) / 2 - 9)
      .attr('cy', -boxH / 2 + 8)
      .attr('r', 3.5)
      .attr('fill', (d) => (d.col === 3 ? '#fb7185' : '#fbbf24'));

    if (!prefersReducedMotion) {
      linkGroup
        .selectAll<SVGPathElement, (typeof resolvedLinks)[number]>('path')
        .filter((d) => d.invalid && !d.mitigated && d.routeId === selectedId)
        .append('animate')
        .attr('attributeName', 'stroke-dashoffset')
        .attr('from', '20')
        .attr('to', '0')
        .attr('dur', '1.2s')
        .attr('repeatCount', 'indefinite');
    }

    nodeGroup
      .append('text')
      .attr('x', (d) => -boxW(d.col) / 2 + 8)
      .attr('y', -2)
      .attr('fill', (d) => {
        if (d.col === 3 && d.invalid && !d.mitigated) return '#fecdd3';
        if (d.col === 2 && d.highRisk) return '#fde68a';
        return '#f1f5f9';
      })
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) => d.label);

    nodeGroup
      .append('text')
      .attr('x', (d) => -boxW(d.col) / 2 + 8)
      .attr('y', 11)
      .attr('fill', (d) => {
        if (d.col === 3 && d.invalid) return d.mitigated ? '#7dd3fc' : '#fda4af';
        if (d.col === 2 && d.highRisk) return '#fcd34d';
        return '#94a3b8';
      })
      .attr('font-size', 9)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => d.subLabel);
  }, [isExpanded, visibleRoutes, selectedRoute, rejectedIds, svgWidth]);

  const isSelectedMitigated = selectedRoute ? rejectedIds.has(selectedRoute.id) : false;
  const previewRejection = useMemo(() => {
    if (!selectedRoute?.rawInvalid) return null;
    return buildRpkiRouteMapRejectionRequest(selectedRoute.rawInvalid, selectedTtlHours);
  }, [selectedRoute, selectedTtlHours]);

  return (
    <section
      aria-label="RPKI Trust and BGP Monitor Overlay"
      className="bg-slate-900 border border-slate-800 rounded-xl shadow-lg overflow-hidden"
    >
      {/* Overlay Header Bar */}
      <div className="px-4 py-3 bg-slate-950 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 rounded-lg bg-rose-950 border border-rose-800 text-rose-400 flex items-center justify-center shrink-0">
            <Radio className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
              <h2 className="text-sm font-bold text-slate-100">
                RPKI Trust &amp; BGP Monitor Overlay (D3.js)
              </h2>
              <span className="text-[11px] font-mono text-rose-400 font-semibold tabular-nums">
                {unmitigatedInvalidCount} Active Invalid Prefixes
              </span>
              <span aria-hidden="true" className="text-slate-600 text-xs">·</span>
              <span className="text-[11px] font-mono text-emerald-400 font-semibold tabular-nums">
                {VALID_BGP_BASELINE_ROUTES.length} ROA Validated Peers
              </span>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Live BGP peer ASN propagation overlay flagging RPKI &lsquo;Invalid&rsquo; announcements from high-risk peering points with hop-by-hop ASN path and origin drill-down.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          {isExpanded && (
            <>
              <div className="relative">
                <Search className="w-3 h-3 text-slate-500 absolute left-2 top-2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Prefix, ASN, IXP..."
                  className="w-36 pl-6 pr-2 py-1 bg-slate-900 border border-slate-800 rounded-md text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="inline-flex bg-slate-900 border border-slate-800 rounded-md p-0.5">
                {(['ALL', 'EMEA', 'APAC', 'AMER'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setRegionFilter(r)}
                    className={`px-2 py-1 rounded text-[11px] transition-colors cursor-pointer whitespace-nowrap ${
                      regionFilter === r
                        ? 'bg-cyan-500/20 text-cyan-200 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {r}
                  </button>
                ))}
              </div>

              <div className="inline-flex bg-slate-900 border border-slate-800 rounded-md p-0.5">
                {(
                  [
                    { id: 'ALL', label: 'All Routes' },
                    { id: 'INVALID', label: 'Invalid Only' },
                    { id: 'VALID', label: 'Valid Only' },
                  ] as const
                ).map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => setStatusFilter(s.id)}
                    className={`px-2 py-1 rounded text-[11px] transition-colors cursor-pointer whitespace-nowrap ${
                      statusFilter === s.id
                        ? 'bg-rose-500/20 text-rose-200 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {s.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => setAutoBlockEeSeaEnabled((v) => !v)}
                className={`px-2.5 py-1.5 rounded-md border text-[11px] font-semibold flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap ${
                  autoBlockEeSeaEnabled
                    ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
                title="Automatically block BGP prefixes originating from or transiting high-risk Eastern Europe & Southeast Asia ASNs"
              >
                <ShieldCheck className="w-3 h-3" />
                <span>
                  {autoBlockEeSeaEnabled
                    ? `Auto-Block EE/SEA (${autoBlockedIds.length})`
                    : 'Auto-Block EE/SEA Off'}
                </span>
              </button>

              <div className="inline-flex bg-slate-900 border border-slate-800 rounded-md p-0.5">
                <button
                  type="button"
                  onClick={() => setPdfTheme('executive_dark')}
                  className={`px-2 py-1 rounded text-[11px] transition-colors cursor-pointer whitespace-nowrap ${
                    pdfTheme === 'executive_dark'
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Dark PDF
                </button>
                <button
                  type="button"
                  onClick={() => setPdfTheme('print_light')}
                  className={`px-2 py-1 rounded text-[11px] transition-colors cursor-pointer whitespace-nowrap ${
                    pdfTheme === 'print_light'
                      ? 'bg-slate-200 text-slate-950 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Print PDF
                </button>
              </div>

              <button
                type="button"
                onClick={() => void handleExportVectorPdf()}
                disabled={isExportingPdf}
                className="px-2.5 py-1.5 rounded-md bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-[11px] font-bold flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
              >
                {isExportingPdf ? (
                  <Loader2 className="w-3 h-3 animate-spin" />
                ) : (
                  <FileDown className="w-3 h-3" />
                )}
                <span>{isExportingPdf ? 'Rendering Vector PDF...' : 'Export Vector PDF'}</span>
              </button>

              <button
                type="button"
                onClick={() => setLiveBmpEnabled((v) => !v)}
                className="px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap"
              >
                {liveBmpEnabled ? (
                  <Pause className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Play className="w-3 h-3 text-amber-400" />
                )}
                <span>{liveBmpEnabled ? 'BMP Live' : 'BMP Paused'}</span>
              </button>

              <button
                type="button"
                onClick={handleInjectSimulatedHijack}
                className="px-2.5 py-1.5 rounded-md bg-rose-950/70 hover:bg-rose-900/70 border border-rose-800 text-rose-200 text-[11px] font-semibold flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Zap className="w-3 h-3" />
                <span>Simulate Hijack</span>
              </button>
            </>
          )}

          <button
            type="button"
            onClick={() => setIsExpanded((prev) => !prev)}
            className="px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            <span>{isExpanded ? 'Collapse Overlay' : 'Expand RPKI Overlay'}</span>
          </button>
        </div>
      </div>

      {pdfExportNotice && (
        <div className="px-4 py-2 bg-slate-950/90 border-b border-cyan-900/60 flex items-center justify-between gap-2 text-[11px] font-mono text-cyan-300">
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>{pdfExportNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setPdfExportNotice(null)}
            className="text-slate-500 hover:text-slate-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Overlay Body: D3 Graph + ASN Path Drill-Down */}
      {isExpanded && (
        <div className="grid grid-cols-1 xl:grid-cols-12 divide-y xl:divide-y-0 xl:divide-x divide-slate-800">
          {/* Left 8 Cols: D3.js BGP Peer & RPKI Graph */}
          <div className="xl:col-span-8 p-4 space-y-2.5 bg-slate-950/40">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
              <div className="flex flex-wrap items-center gap-3">
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400 inline-block" />
                  <span>Sovereign Core (AS64512)</span>
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-amber-400 inline-block" />
                  <span>High-Risk Peering Point</span>
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-rose-500 inline-block" />
                  <span>RPKI Invalid Prefix</span>
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-sm bg-emerald-400 inline-block" />
                  <span>ROA Validated</span>
                </span>
              </div>

              {hoveredNodeInfo ? (
                <span
                  className={
                    hoveredNodeInfo.invalid && !hoveredNodeInfo.mitigated
                      ? 'text-rose-300 font-semibold'
                      : hoveredNodeInfo.highRisk
                      ? 'text-amber-300 font-semibold'
                      : 'text-cyan-300'
                  }
                >
                  Inspecting {hoveredNodeInfo.label} · {hoveredNodeInfo.subLabel}
                </span>
              ) : (
                <span className="text-slate-500">
                  Click any prefix or peer ASN to inspect AS_PATH &amp; origin
                </span>
              )}
            </div>

            <div
              ref={containerRef}
              className="w-full overflow-x-auto rounded-lg bg-slate-950 border border-slate-800/90"
            >
              <svg
                ref={svgRef}
                data-rpki-export-svg="true"
                className="w-full block min-w-[580px]"
                height={Math.max(320, visibleRoutes.length * 48 + 70)}
                role="img"
                aria-label="D3 BGP peer ASN and RPKI validation graph"
              />
            </div>
          </div>

          {/* Right 4 Cols: ASN Path & Origin Drill-Down */}
          <div className="xl:col-span-4 p-4 bg-slate-900 flex flex-col justify-between gap-4 font-mono text-xs">
            {selectedRoute ? (
              <>
                <div className="space-y-3.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] text-slate-400 block">
                        Selected BGP Announcement Drill-Down
                      </span>
                      <div className="text-base font-bold text-slate-100 tabular-nums mt-0.5">
                        {selectedRoute.prefix}
                      </div>
                    </div>
                    {selectedRoute.rpkiStatus === 'INVALID' ? (
                      <span
                        className={`inline-flex items-center gap-1 text-[11px] font-bold shrink-0 ${
                          isSelectedMitigated ? 'text-sky-400' : 'text-rose-400'
                        }`}
                      >
                        {isSelectedMitigated ? (
                          <ShieldCheck className="w-3.5 h-3.5" />
                        ) : (
                          <ShieldAlert className="w-3.5 h-3.5" />
                        )}
                        <span>{isSelectedMitigated ? 'Mitigated' : 'RPKI Invalid'}</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[11px] font-bold text-emerald-400 shrink-0">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>ROA Valid</span>
                      </span>
                    )}
                  </div>

                  {/* Origin ASN vs Expected ROA ASN */}
                  <div className="grid grid-cols-2 gap-2">
                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
                      <span className="text-[10px] text-slate-500 block">
                        Observed Origin ASN
                      </span>
                      <div
                        className={`text-sm font-bold tabular-nums mt-0.5 ${
                          selectedRoute.rpkiStatus === 'INVALID'
                            ? 'text-rose-400'
                            : 'text-emerald-400'
                        }`}
                      >
                        AS{selectedRoute.originAsn}
                      </div>
                    </div>
                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
                      <span className="text-[10px] text-slate-500 block">
                        Expected ROA ASN
                      </span>
                      <div className="text-sm font-bold text-cyan-300 tabular-nums mt-0.5">
                        AS{selectedRoute.expectedRoaAsn}
                      </div>
                    </div>
                  </div>

                  {/* Peering Point & Monitor Metadata */}
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-500">Peering Point:</span>
                      <span
                        className={
                          selectedRoute.rpkiStatus === 'INVALID'
                            ? 'text-amber-300 font-semibold text-right'
                            : 'text-slate-200 font-semibold text-right'
                        }
                      >
                        {selectedRoute.peeringPoint}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-500">Region / BMP Node:</span>
                      <span className="text-slate-300">
                        {selectedRoute.region} · {selectedRoute.bgpMonitorNode}
                      </span>
                    </div>
                    {selectedRoute.violationReason && (
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-500">ROA Violation:</span>
                        <span className="text-rose-300 font-semibold">
                          {selectedRoute.violationReason}
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Hop-by-Hop AS_PATH Drill-Down */}
                  <div className="space-y-1.5">
                    <span className="text-[11px] text-slate-400 font-bold flex items-center gap-1">
                      <Globe className="w-3 h-3 text-cyan-400" />
                      <span>Observed BGP AS_PATH Propagation</span>
                    </span>
                    <div className="space-y-1.5">
                      {selectedRoute.asnPath.map((hop, idx) => (
                        <div key={`${hop.asn}-${idx}`} className="flex items-center gap-2">
                          <div
                            className={`flex-1 px-2.5 py-1.5 rounded-md border flex items-center justify-between gap-2 text-[11px] ${
                              hop.highRisk
                                ? 'bg-rose-950/45 border-rose-800/80 text-rose-200'
                                : idx === 0
                                ? 'bg-cyan-950/35 border-cyan-800/70 text-cyan-200'
                                : 'bg-slate-950 border-slate-800 text-slate-300'
                            }`}
                          >
                            <span className="font-bold tabular-nums">AS{hop.asn}</span>
                            <span className="truncate text-[10px] text-slate-300">{hop.org}</span>
                            {hop.highRisk && (
                              <span className="text-[10px] font-bold text-amber-300 flex items-center gap-0.5 shrink-0">
                                <AlertTriangle className="w-2.5 h-2.5" />
                                <span>High-Risk</span>
                              </span>
                            )}
                          </div>
                          {idx < selectedRoute.asnPath.length - 1 && (
                            <ArrowRight className="w-3 h-3 text-slate-600 shrink-0" />
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Action Footer for Invalid Prefix */}
                {selectedRoute.rpkiStatus === 'INVALID' && selectedRoute.rawInvalid ? (
                  <div className="pt-3 border-t border-slate-800 space-y-2.5">
                    {isSelectedMitigated ? (
                      <div className="px-3 py-2 rounded-lg bg-sky-950/50 border border-sky-800 text-sky-200 text-[11px] flex items-center gap-2">
                        <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
                        <span>
                          Upstream route-map rejection active in Firewall Fleet.
                        </span>
                      </div>
                    ) : (
                      <>
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <button
                            type="button"
                            onClick={() => setShowCliPreview((v) => !v)}
                            className="text-slate-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
                          >
                            <Terminal className="w-3 h-3" />
                            <span>{showCliPreview ? 'Hide Route-Map CLI' : 'Preview Route-Map CLI'}</span>
                          </button>

                          <label className="flex items-center gap-1.5 text-slate-400">
                            <span>TTL:</span>
                            <select
                              value={selectedTtlHours}
                              onChange={(e) => setSelectedTtlHours(Number(e.target.value))}
                              className="bg-slate-950 border border-slate-700 text-slate-200 rounded px-1.5 py-0.5 text-[11px] cursor-pointer"
                            >
                              <option value={1}>1h</option>
                              <option value={4}>4h</option>
                              <option value={12}>12h</option>
                              <option value={24}>24h</option>
                            </select>
                          </label>
                        </div>

                        {showCliPreview && previewRejection && (
                          <pre className="p-2 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-300 overflow-x-auto leading-relaxed">
                            {previewRejection.cliSnippet}
                          </pre>
                        )}

                        <button
                          type="button"
                          onClick={() =>
                            onInitiateRpkiRouteMapRejection(
                              buildRpkiRouteMapRejectionRequest(
                                selectedRoute.rawInvalid!,
                                selectedTtlHours
                              )
                            )
                          }
                          className="w-full px-3 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs flex items-center justify-center gap-2 transition-colors cursor-pointer"
                        >
                          <Ban className="w-3.5 h-3.5" />
                          <span>Reject Prefix Upstream ({selectedTtlHours}h TTL)</span>
                        </button>
                      </>
                    )}
                  </div>
                ) : (
                  <div className="pt-3 border-t border-slate-800 text-[11px] text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>Cryptographic RPKI ROA signature verified across all hops.</span>
                  </div>
                )}
              </>
            ) : (
              <div className="text-slate-500 text-center py-8">
                No BGP routes match the current filter.
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
