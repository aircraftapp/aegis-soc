import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  GitBranch,
  Database,
  Flame,
  Code2,
  Search,
  RotateCcw,
  ArrowRight,
  Layers,
  ShieldCheck,
  Filter,
} from 'lucide-react';

type LineageLayer = 'graphql' | 'postgresql' | 'firestore';
type EdgeSemantic = 'sql_join' | 'graphql_write' | 'dual_write_sync' | 'auth_scope';
type ForensicPresetId =
  | 'all'
  | 'forensic_join'
  | 'red_team_dual_write'
  | 'nsx_threat_chains'
  | 'db_health_pitr';

interface LineageNode {
  id: string;
  label: string;
  subtitle: string;
  layer: LineageLayer;
  rowOrder: number;
  schemaSummary: string;
  securityBoundary: string;
  typicalLatency: string;
  presets: ForensicPresetId[];
}

interface LineageEdge {
  id: string;
  source: string;
  target: string;
  semantic: EdgeSemantic;
  label: string;
  presets: ForensicPresetId[];
}

const LINEAGE_NODES: LineageNode[] = [
  // Layer 0: GraphQL API Nodes (POST /api/graphql)
  {
    id: 'gql-forensicAssetJoins',
    label: 'forensicAssetJoins',
    subtitle: 'Query · 5-Table Relational Join',
    layer: 'graphql',
    rowOrder: 0,
    schemaSummary: 'Args: (tier, criticality, search) -> RelationalForensicJoinResult',
    securityBoundary: 'Optional Firebase Bearer (scoped user rows + baseline catalog)',
    typicalLatency: '14–42 ms SQL Join',
    presets: ['all', 'forensic_join', 'nsx_threat_chains'],
  },
  {
    id: 'gql-socOverviewSnapshot',
    label: 'socOverviewSnapshot',
    subtitle: 'Query · Batched SOC Telemetry',
    layer: 'graphql',
    rowOrder: 1,
    schemaSummary: 'Aggregates ledger, assets, NSX policies, threat chains & Red Team metrics',
    securityBoundary: 'Single-roundtrip GraphQL v1 · Depth <= 8 WAF',
    typicalLatency: '18–35 ms Batched',
    presets: ['all', 'forensic_join', 'nsx_threat_chains'],
  },
  {
    id: 'gql-forensicDatabaseHealth',
    label: 'forensicDatabaseHealth',
    subtitle: 'Query · pg_stat_database Probe',
    layer: 'graphql',
    rowOrder: 2,
    schemaSummary: 'Returns ingestionRateEps, totalDbSizeMb, walArchiveMb, queryLatencyMs',
    securityBoundary: 'Read-only system catalog telemetry (no secrets exposed)',
    typicalLatency: '8–19 ms Catalog Probe',
    presets: ['all', 'db_health_pitr'],
  },
  {
    id: 'gql-forensicLogs',
    label: 'forensicLogs',
    subtitle: 'Query · Signed Ledger Stream',
    layer: 'graphql',
    rowOrder: 3,
    schemaSummary: 'Args: (limit: Int) -> [ForensicLedgerEntry!]',
    securityBoundary: 'Firebase UID owner scoping via PostgreSQL users.id FK',
    typicalLatency: '6–14 ms Indexed Scan',
    presets: ['all', 'forensic_join', 'db_health_pitr'],
  },
  {
    id: 'gql-launchRedTeamExercise',
    label: 'launchRedTeamExercise',
    subtitle: 'Mutation · Dual-Store Audit',
    layer: 'graphql',
    rowOrder: 4,
    schemaSummary: 'Input: RedTeamExerciseInput -> Persisted RedTeamExercise',
    securityBoundary: 'Strict Firebase ID Token required (HTTP 401 if unverified)',
    typicalLatency: '22–48 ms ACID Write',
    presets: ['all', 'red_team_dual_write'],
  },
  {
    id: 'gql-registerRelationalAsset',
    label: 'registerRelationalAsset',
    subtitle: 'Mutation · Asset Upsert',
    layer: 'graphql',
    rowOrder: 5,
    schemaSummary: 'Input: RelationalAssetInput -> Upserts relational_assets row',
    securityBoundary: 'Strict Firebase ID Token + enum/regex input validation',
    typicalLatency: '15–30 ms Upsert',
    presets: ['all', 'forensic_join', 'red_team_dual_write'],
  },
  {
    id: 'gql-nsxPolicies',
    label: 'nsxPolicies & threatChains',
    subtitle: 'Query · Micro-Seg & Lateral Flow',
    layer: 'graphql',
    rowOrder: 6,
    schemaSummary: 'Returns NsxPolicy[] and ThreatChainSnapshot[] for SOC & NSX consoles',
    securityBoundary: 'Scoped to authenticated operator UID',
    typicalLatency: '9–20 ms Indexed Read',
    presets: ['all', 'nsx_threat_chains'],
  },

  // Layer 1: PostgreSQL 16 ACID Tables (Cloud SQL + Drizzle ORM)
  {
    id: 'pg-users',
    label: 'users',
    subtitle: 'PK id · UNIQUE uid (Firebase Auth)',
    layer: 'postgresql',
    rowOrder: 0,
    schemaSummary: 'Columns: id, uid, email, display_name, created_at',
    securityBoundary: 'Root tenant FK for all user-scoped relational forensic tables',
    typicalLatency: '1.2 ms PK Lookup',
    presets: ['all', 'forensic_join', 'red_team_dual_write', 'nsx_threat_chains', 'db_health_pitr'],
  },
  {
    id: 'pg-relational_assets',
    label: 'relational_assets',
    subtitle: 'Inventory · Tier & Criticality',
    layer: 'postgresql',
    rowOrder: 1,
    schemaSummary: 'asset_code, hostname, ip_address, asset_tier, os_platform, edr_coverage',
    securityBoundary: 'FK user_id -> users.id (ON DELETE CASCADE) · Parameterized Drizzle',
    typicalLatency: '2.4 ms B-Tree Join',
    presets: ['all', 'forensic_join', 'red_team_dual_write'],
  },
  {
    id: 'pg-forensic_ledger_entries',
    label: 'forensic_ledger_entries',
    subtitle: 'SHA-256 & Ed25519 ACID Ledger',
    layer: 'postgresql',
    rowOrder: 2,
    schemaSummary: 'entry_code, incident_id, action_type, sha256_digest, ed25519_signature',
    securityBoundary: 'Append-only custody log with savepoint rollback verification',
    typicalLatency: '3.1 ms Indexed Scan',
    presets: ['all', 'forensic_join', 'db_health_pitr'],
  },
  {
    id: 'pg-threat_chain_snapshots',
    label: 'threat_chain_snapshots',
    subtitle: 'Lateral Movement Attack Chains',
    layer: 'postgresql',
    rowOrder: 3,
    schemaSummary: 'chain_code, threat_category, entry_node, target_node, mitre_sequence',
    securityBoundary: 'Tracks Confirmed Exfiltration vs Internal Probing graphs',
    typicalLatency: '2.8 ms Join',
    presets: ['all', 'forensic_join', 'nsx_threat_chains'],
  },
  {
    id: 'pg-nsx_microseg_policies',
    label: 'nsx_microseg_policies',
    subtitle: 'NSX-T DFW & ALB Policy Store',
    layer: 'postgresql',
    rowOrder: 4,
    schemaSummary: 'policy_code, platform_tier, segment_scope, enforcement_action, revision',
    securityBoundary: 'ACID mirror of deployed East-West micro-segmentation rules',
    typicalLatency: '2.5 ms Lookup',
    presets: ['all', 'forensic_join', 'nsx_threat_chains'],
  },
  {
    id: 'pg-red_team_exercises',
    label: 'red_team_exercises',
    subtitle: 'DORA TLPT Adversary Runs',
    layer: 'postgresql',
    rowOrder: 5,
    schemaSummary: 'exercise_code, adversary_profile, mitre_tactics, detection_rate_pct, mttd',
    securityBoundary: 'Persisted via GraphQL mutation + synchronized to Firestore audit',
    typicalLatency: '3.4 ms Insert/Scan',
    presets: ['all', 'forensic_join', 'red_team_dual_write'],
  },
  {
    id: 'pg-pitr_checkpoints',
    label: 'pitr_recovery_checkpoints',
    subtitle: 'WAL Watermarks & Drill State',
    layer: 'postgresql',
    rowOrder: 6,
    schemaSummary: 'checkpoint_label, ledger_watermark_id, wal_sequence_hash, notes',
    securityBoundary: 'Backs cyberattack ACID rollback & pg_stat_database health metrics',
    typicalLatency: '2.1 ms Watermark Read',
    presets: ['all', 'db_health_pitr'],
  },

  // Layer 2: Firestore Real-Time Collections (firestore.rules protected)
  {
    id: 'fs-users',
    label: '/users/{uid}',
    subtitle: 'Operator Identity & Role',
    layer: 'firestore',
    rowOrder: 0,
    schemaSummary: 'uid, displayName, email, role (operator|admin), createdAt, updatedAt',
    securityBoundary: 'isOwner(userId) + email_verified == true enforced in firestore.rules',
    typicalLatency: 'Real-Time Snapshot',
    presets: ['all', 'forensic_join', 'red_team_dual_write', 'nsx_threat_chains', 'db_health_pitr'],
  },
  {
    id: 'fs-legalEvidenceVault',
    label: '/legalEvidenceVault',
    subtitle: 'Court-Admissible Custody Seals',
    layer: 'firestore',
    rowOrder: 1,
    schemaSummary: 'Signed Ed25519 custody bundles & SHA-256 chain verification proofs',
    securityBoundary: 'Owner-scoped immutable evidence archive (delete denied)',
    typicalLatency: 'Real-Time Listener',
    presets: ['all', 'forensic_join', 'db_health_pitr'],
  },
  {
    id: 'fs-complianceAuditLogs',
    label: '/complianceAuditLogs',
    subtitle: 'NIST / DORA / NIS2 Hash Logs',
    layer: 'firestore',
    rowOrder: 2,
    schemaSummary: 'scanId, controlsPassed, chainHash, previousHash, remediatedCveIds',
    securityBoundary: 'Strict schema validator isValidComplianceAuditLog() in rules',
    typicalLatency: 'Real-Time Listener',
    presets: ['all', 'db_health_pitr'],
  },
  {
    id: 'fs-sovereignEdgeGateways',
    label: '/sovereignEdgeGateways',
    subtitle: 'Edge Trust Score & Hardware Integrity',
    layer: 'firestore',
    rowOrder: 3,
    schemaSummary: 'gatewayId, trustScore, tpmAttestationStatus, pqcCipherSuite',
    securityBoundary: 'Live telemetry listener powering GlobalInfrastructureStatus',
    typicalLatency: 'Real-Time Listener',
    presets: ['all', 'nsx_threat_chains'],
  },
  {
    id: 'fs-nsxPolicyDeployments',
    label: '/nsxPolicyDeployments',
    subtitle: 'Live NSX-T Policy Push Audit',
    layer: 'firestore',
    rowOrder: 4,
    schemaSummary: 'policyId, platformTier, segmentScope, action, ownerId, deployedAt',
    securityBoundary: 'Mirrors PostgreSQL nsx_microseg_policies for real-time SOC sync',
    typicalLatency: 'Dual-Write Sync',
    presets: ['all', 'nsx_threat_chains'],
  },
  {
    id: 'fs-redTeamOperations',
    label: '/redTeamOperations',
    subtitle: 'Append-Only TLPT Audit Trail',
    layer: 'firestore',
    rowOrder: 5,
    schemaSummary: 'operationId, adversaryProfile, detectionRatePct, mttdSeconds, status',
    securityBoundary: 'Mirrors PostgreSQL red_team_exercises with ownerId enforcement',
    typicalLatency: 'Dual-Write Sync',
    presets: ['all', 'red_team_dual_write'],
  },
];

const LINEAGE_EDGES: LineageEdge[] = [
  // forensicAssetJoins 5-table LEFT JOIN
  { id: 'e1', source: 'gql-forensicAssetJoins', target: 'pg-relational_assets', semantic: 'sql_join', label: 'Base Table Scan', presets: ['all', 'forensic_join'] },
  { id: 'e2', source: 'gql-forensicAssetJoins', target: 'pg-forensic_ledger_entries', semantic: 'sql_join', label: 'LEFT JOIN (Logs)', presets: ['all', 'forensic_join'] },
  { id: 'e3', source: 'gql-forensicAssetJoins', target: 'pg-threat_chain_snapshots', semantic: 'sql_join', label: 'LEFT JOIN (Threats)', presets: ['all', 'forensic_join', 'nsx_threat_chains'] },
  { id: 'e4', source: 'gql-forensicAssetJoins', target: 'pg-nsx_microseg_policies', semantic: 'sql_join', label: 'LEFT JOIN (NSX)', presets: ['all', 'forensic_join', 'nsx_threat_chains'] },
  { id: 'e5', source: 'gql-forensicAssetJoins', target: 'pg-red_team_exercises', semantic: 'sql_join', label: 'LEFT JOIN (TLPT)', presets: ['all', 'forensic_join'] },

  // socOverviewSnapshot batched reads
  { id: 'e6', source: 'gql-socOverviewSnapshot', target: 'pg-relational_assets', semantic: 'sql_join', label: 'Count Assets', presets: ['all', 'forensic_join'] },
  { id: 'e7', source: 'gql-socOverviewSnapshot', target: 'pg-forensic_ledger_entries', semantic: 'sql_join', label: 'Count Ledger', presets: ['all', 'forensic_join'] },
  { id: 'e8', source: 'gql-socOverviewSnapshot', target: 'pg-threat_chain_snapshots', semantic: 'sql_join', label: 'Active Chains', presets: ['all', 'nsx_threat_chains'] },
  { id: 'e9', source: 'gql-socOverviewSnapshot', target: 'pg-nsx_microseg_policies', semantic: 'sql_join', label: 'NSX Rules', presets: ['all', 'nsx_threat_chains'] },
  { id: 'e10', source: 'gql-socOverviewSnapshot', target: 'pg-red_team_exercises', semantic: 'sql_join', label: 'Avg Detection %', presets: ['all', 'red_team_dual_write'] },

  // DB Health & Forensic Logs
  { id: 'e11', source: 'gql-forensicDatabaseHealth', target: 'pg-forensic_ledger_entries', semantic: 'sql_join', label: 'pg_stat & Row Rate', presets: ['all', 'db_health_pitr'] },
  { id: 'e12', source: 'gql-forensicDatabaseHealth', target: 'pg-pitr_checkpoints', semantic: 'sql_join', label: 'WAL Watermark', presets: ['all', 'db_health_pitr'] },
  { id: 'e13', source: 'gql-forensicLogs', target: 'pg-forensic_ledger_entries', semantic: 'sql_join', label: 'Ordered Ledger Read', presets: ['all', 'forensic_join', 'db_health_pitr'] },

  // GraphQL Mutations -> PostgreSQL Writes
  { id: 'e14', source: 'gql-launchRedTeamExercise', target: 'pg-red_team_exercises', semantic: 'graphql_write', label: 'INSERT Exercise', presets: ['all', 'red_team_dual_write'] },
  { id: 'e15', source: 'gql-registerRelationalAsset', target: 'pg-relational_assets', semantic: 'graphql_write', label: 'UPSERT Asset', presets: ['all', 'forensic_join', 'red_team_dual_write'] },
  { id: 'e16', source: 'gql-nsxPolicies', target: 'pg-nsx_microseg_policies', semantic: 'sql_join', label: 'Query Policies', presets: ['all', 'nsx_threat_chains'] },
  { id: 'e17', source: 'gql-nsxPolicies', target: 'pg-threat_chain_snapshots', semantic: 'sql_join', label: 'Query Chains', presets: ['all', 'nsx_threat_chains'] },

  // PostgreSQL <-> Firestore Dual-Write & Auth Identity Lineage
  { id: 'e18', source: 'pg-users', target: 'fs-users', semantic: 'auth_scope', label: 'Firebase UID Identity', presets: ['all', 'forensic_join', 'red_team_dual_write', 'nsx_threat_chains', 'db_health_pitr'] },
  { id: 'e19', source: 'pg-forensic_ledger_entries', target: 'fs-legalEvidenceVault', semantic: 'dual_write_sync', label: 'Ed25519 Custody Seal', presets: ['all', 'forensic_join', 'db_health_pitr'] },
  { id: 'e20', source: 'pg-pitr_checkpoints', target: 'fs-complianceAuditLogs', semantic: 'dual_write_sync', label: 'DORA Audit Hash', presets: ['all', 'db_health_pitr'] },
  { id: 'e21', source: 'pg-threat_chain_snapshots', target: 'fs-sovereignEdgeGateways', semantic: 'dual_write_sync', label: 'Edge Trust Impact', presets: ['all', 'nsx_threat_chains'] },
  { id: 'e22', source: 'pg-nsx_microseg_policies', target: 'fs-nsxPolicyDeployments', semantic: 'dual_write_sync', label: 'Policy Mirror Sync', presets: ['all', 'nsx_threat_chains'] },
  { id: 'e23', source: 'pg-red_team_exercises', target: 'fs-redTeamOperations', semantic: 'dual_write_sync', label: 'Dual-Write TLPT Audit', presets: ['all', 'red_team_dual_write'] },
];

const LAYER_META: Record<
  LineageLayer,
  { title: string; subtitle: string; color: string; bgTint: string; stroke: string }
> = {
  graphql: {
    title: 'GraphQL API Layer',
    subtitle: 'POST /api/graphql · Type-Safe Resolvers',
    color: '#22d3ee',
    bgTint: '#083344',
    stroke: '#06b6d4',
  },
  postgresql: {
    title: 'PostgreSQL 16 (Cloud SQL)',
    subtitle: 'Drizzle ORM · ACID Forensic & Asset Joins',
    color: '#34d399',
    bgTint: '#052e2b',
    stroke: '#10b981',
  },
  firestore: {
    title: 'Firestore Collections',
    subtitle: 'Real-Time Listeners · Owner-Scoped Rules',
    color: '#f59e0b',
    bgTint: '#3b2106',
    stroke: '#f59e0b',
  },
};

const SEMANTIC_STYLE: Record<
  EdgeSemantic,
  { label: string; color: string; dash: string }
> = {
  sql_join: { label: 'SQL Join / Read', color: '#38bdf8', dash: '' },
  graphql_write: { label: 'GraphQL Mutation / ACID Write', color: '#f59e0b', dash: '6,3' },
  dual_write_sync: { label: 'Dual-Write Mirror / Audit Sync', color: '#34d399', dash: '2,3' },
  auth_scope: { label: 'Firebase UID / Tenant Scope', color: '#a78bfa', dash: '4,4' },
};

const PRESET_FILTERS: Array<{ id: ForensicPresetId; label: string }> = [
  { id: 'all', label: 'Full Lineage Topology' },
  { id: 'forensic_join', label: 'Forensic 5-Table Asset Join' },
  { id: 'red_team_dual_write', label: 'Red Team Dual-Write Pipeline' },
  { id: 'nsx_threat_chains', label: 'NSX-T & Lateral Threat Chains' },
  { id: 'db_health_pitr', label: 'DB Health & PITR Ledger' },
];

export const DataLineageGraphPanel: React.FC = () => {
  const [activePreset, setActivePreset] = useState<ForensicPresetId>('all');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('gql-forensicAssetJoins');
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);

  const svgContainerRef = useRef<HTMLDivElement | null>(null);
  const resetZoomRef = useRef<(() => void) | null>(null);

  const visibleNodes = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return LINEAGE_NODES.filter((n) => {
      if (!n.presets.includes(activePreset)) return false;
      if (!q) return true;
      return (
        n.label.toLowerCase().includes(q) ||
        n.subtitle.toLowerCase().includes(q) ||
        n.schemaSummary.toLowerCase().includes(q)
      );
    });
  }, [activePreset, searchTerm]);

  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(
    () =>
      LINEAGE_EDGES.filter(
        (e) =>
          e.presets.includes(activePreset) &&
          visibleNodeIds.has(e.source) &&
          visibleNodeIds.has(e.target)
      ),
    [activePreset, visibleNodeIds]
  );

  // Ensure selectedNodeId stays valid when filtering
  const effectiveFocusId = useMemo(() => {
    if (hoveredNodeId && visibleNodeIds.has(hoveredNodeId)) return hoveredNodeId;
    if (selectedNodeId && visibleNodeIds.has(selectedNodeId)) return selectedNodeId;
    return visibleNodes[0]?.id || null;
  }, [hoveredNodeId, selectedNodeId, visibleNodeIds, visibleNodes]);

  // Compute full transitive upstream + downstream lineage chain for focused node
  const highlightedLineage = useMemo(() => {
    const nodeSet = new Set<string>();
    const edgeSet = new Set<string>();
    if (!effectiveFocusId) return { nodeSet, edgeSet };

    nodeSet.add(effectiveFocusId);

    // Traverse downstream (source -> target)
    const downQueue = [effectiveFocusId];
    const visitedDown = new Set<string>([effectiveFocusId]);
    while (downQueue.length > 0) {
      const cur = downQueue.shift()!;
      for (const edge of visibleEdges) {
        if (edge.source === cur) {
          edgeSet.add(edge.id);
          nodeSet.add(edge.target);
          if (!visitedDown.has(edge.target)) {
            visitedDown.add(edge.target);
            downQueue.push(edge.target);
          }
        }
      }
    }

    // Traverse upstream (target -> source)
    const upQueue = [effectiveFocusId];
    const visitedUp = new Set<string>([effectiveFocusId]);
    while (upQueue.length > 0) {
      const cur = upQueue.shift()!;
      for (const edge of visibleEdges) {
        if (edge.target === cur) {
          edgeSet.add(edge.id);
          nodeSet.add(edge.source);
          if (!visitedUp.has(edge.source)) {
            visitedUp.add(edge.source);
            upQueue.push(edge.source);
          }
        }
      }
    }

    return { nodeSet, edgeSet };
  }, [effectiveFocusId, visibleEdges]);

  const inspectedNode = useMemo(
    () =>
      LINEAGE_NODES.find((n) => n.id === (selectedNodeId && visibleNodeIds.has(selectedNodeId) ? selectedNodeId : visibleNodes[0]?.id)) ||
      null,
    [selectedNodeId, visibleNodeIds, visibleNodes]
  );

  const inspectedConnections = useMemo(() => {
    if (!inspectedNode) return { upstream: [], downstream: [] };
    const upstream = visibleEdges
      .filter((e) => e.target === inspectedNode.id)
      .map((e) => ({
        edge: e,
        node: LINEAGE_NODES.find((n) => n.id === e.source)!,
      }))
      .filter((x) => Boolean(x.node));
    const downstream = visibleEdges
      .filter((e) => e.source === inspectedNode.id)
      .map((e) => ({
        edge: e,
        node: LINEAGE_NODES.find((n) => n.id === e.target)!,
      }))
      .filter((x) => Boolean(x.node));
    return { upstream, downstream };
  }, [inspectedNode, visibleEdges]);

  // Render Responsive Interactive D3.js Data Lineage Graph
  useEffect(() => {
    const container = svgContainerRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const drawGraph = () => {
      const width = Math.max(660, container.clientWidth);
      const height = 470;
      const nodeW = Math.min(200, Math.max(162, (width - 140) / 3.4));
      const nodeH = 48;
      const colX: Record<LineageLayer, number> = {
        graphql: 28,
        postgresql: width / 2 - nodeW / 2,
        firestore: width - nodeW - 28,
      };

      const root = d3.select(container);
      root.selectAll('*').remove();

      const svg = root
        .append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('viewBox', `0 0 ${width} ${height}`)
        .attr('role', 'img')
        .attr('aria-label', 'Interactive Data Lineage Graph across GraphQL, PostgreSQL, and Firestore');

      // Arrowhead markers per semantic color
      const defs = svg.append('defs');
      (Object.entries(SEMANTIC_STYLE) as Array<[EdgeSemantic, { color: string }]>).forEach(
        ([semKey, st]) => {
          defs
            .append('marker')
            .attr('id', `arrow-${semKey}`)
            .attr('viewBox', '0 -4 8 8')
            .attr('refX', 7)
            .attr('refY', 0)
            .attr('markerWidth', 6)
            .attr('markerHeight', 6)
            .attr('orient', 'auto')
            .append('path')
            .attr('d', 'M0,-4L8,0L0,4')
            .attr('fill', st.color);
        }
      );

      const viewportG = svg.append('g').attr('class', 'lineage-viewport');

      // Interactive Zoom & Pan
      const zoomBehavior = d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.75, 1.85])
        .on('zoom', (event) => {
          viewportG.attr('transform', event.transform.toString());
        });

      svg.call(zoomBehavior);
      resetZoomRef.current = () => {
        if (prefersReducedMotion) {
          svg.call(zoomBehavior.transform, d3.zoomIdentity);
        } else {
          svg.transition().duration(280).call(zoomBehavior.transform, d3.zoomIdentity);
        }
      };

      // Swimlane column headers & vertical framing guides
      const layers: LineageLayer[] = ['graphql', 'postgresql', 'firestore'];
      layers.forEach((layer) => {
        const meta = LAYER_META[layer];
        const x = colX[layer];
        viewportG
          .append('rect')
          .attr('x', x - 10)
          .attr('y', 10)
          .attr('width', nodeW + 20)
          .attr('height', height - 20)
          .attr('rx', 10)
          .attr('fill', '#0b1220')
          .attr('stroke', '#1e293b')
          .attr('stroke-width', 1);

        viewportG
          .append('text')
          .attr('x', x)
          .attr('y', 30)
          .attr('fill', meta.color)
          .attr('font-size', '11px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(meta.title);

        viewportG
          .append('text')
          .attr('x', x)
          .attr('y', 44)
          .attr('fill', '#64748b')
          .attr('font-size', '9.5px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(meta.subtitle.slice(0, 34));
      });

      // Compute clean vertical positions per layer column
      const nodeCoords = new Map<string, { x: number; y: number; cx: number; cy: number }>();
      layers.forEach((layer) => {
        const colNodes = visibleNodes
          .filter((n) => n.layer === layer)
          .sort((a, b) => a.rowOrder - b.rowOrder);
        const topStart = 60;
        const usableH = height - topStart - 24;
        const step = colNodes.length > 0 ? Math.min(58, usableH / colNodes.length) : 56;
        const totalBlockH = colNodes.length * step;
        const yOffset = topStart + Math.max(0, (usableH - totalBlockH) / 2);

        colNodes.forEach((n, idx) => {
          const x = colX[layer];
          const y = yOffset + idx * step;
          nodeCoords.set(n.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2 });
        });
      });

      // Draw curved Sankey/Bezier lineage edges
      const linkGen = d3
        .linkHorizontal<
          { source: [number, number]; target: [number, number] },
          [number, number]
        >()
        .x((d) => d[0])
        .y((d) => d[1]);

      const edgesLayer = viewportG.append('g').attr('class', 'lineage-edges');

      visibleEdges.forEach((edge) => {
        const s = nodeCoords.get(edge.source);
        const t = nodeCoords.get(edge.target);
        if (!s || !t) return;

        const isHighlighted =
          highlightedLineage.edgeSet.size === 0 || highlightedLineage.edgeSet.has(edge.id);
        const style = SEMANTIC_STYLE[edge.semantic];

        const pathEl = edgesLayer
          .append('path')
          .attr(
            'd',
            linkGen({
              source: [s.x + nodeW, s.cy],
              target: [t.x - 4, t.cy],
            }) || ''
          )
          .attr('fill', 'none')
          .attr('stroke', style.color)
          .attr('stroke-width', isHighlighted ? 2.1 : 1.1)
          .attr('stroke-dasharray', style.dash || null)
          .attr('marker-end', `url(#arrow-${edge.semantic})`)
          .attr('opacity', isHighlighted ? 0.92 : 0.14);

        if (!prefersReducedMotion && isHighlighted) {
          pathEl.attr('opacity', 0.25).transition().duration(240).attr('opacity', 0.92);
        }

        // Show midpoint semantic label only for highlighted edges when focused
        if (highlightedLineage.edgeSet.has(edge.id) && highlightedLineage.edgeSet.size <= 10) {
          const mx = (s.x + nodeW + t.x) / 2;
          const my = (s.cy + t.cy) / 2 - 4;
          edgesLayer
            .append('text')
            .attr('x', mx)
            .attr('y', my)
            .attr('text-anchor', 'middle')
            .attr('fill', '#cbd5e1')
            .attr('font-size', '8.5px')
            .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
            .text(edge.label);
        }
      });

      // Draw interactive lineage nodes
      const nodesLayer = viewportG.append('g').attr('class', 'lineage-nodes');

      visibleNodes.forEach((node) => {
        const pos = nodeCoords.get(node.id);
        if (!pos) return;
        const meta = LAYER_META[node.layer];
        const isSelected = inspectedNode?.id === node.id;
        const isInLineage =
          highlightedLineage.nodeSet.size === 0 || highlightedLineage.nodeSet.has(node.id);

        const g = nodesLayer
          .append('g')
          .attr('transform', `translate(${pos.x},${pos.y})`)
          .style('cursor', 'pointer')
          .attr('opacity', isInLineage ? 1 : 0.26)
          .on('click', () => setSelectedNodeId(node.id))
          .on('mouseenter', () => setHoveredNodeId(node.id))
          .on('mouseleave', () => setHoveredNodeId(null));

        g.append('rect')
          .attr('width', nodeW)
          .attr('height', nodeH)
          .attr('rx', 7)
          .attr('fill', isSelected ? meta.bgTint : '#0f172a')
          .attr('stroke', isSelected ? meta.color : isInLineage ? meta.stroke : '#334155')
          .attr('stroke-width', isSelected ? 2 : 1.2);

        g.append('text')
          .attr('x', 10)
          .attr('y', 19)
          .attr('fill', '#f8fafc')
          .attr('font-size', '11px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(node.label.length > 24 ? `${node.label.slice(0, 23)}…` : node.label);

        g.append('text')
          .attr('x', 10)
          .attr('y', 35)
          .attr('fill', '#94a3b8')
          .attr('font-size', '9px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(node.subtitle.length > 28 ? `${node.subtitle.slice(0, 27)}…` : node.subtitle);
      });
    };

    drawGraph();
    const ro = new ResizeObserver(() => drawGraph());
    ro.observe(container);
    return () => ro.disconnect();
  }, [visibleNodes, visibleEdges, highlightedLineage, inspectedNode]);

  return (
    <section
      aria-label="Interactive Data Lineage Graph"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
              <GitBranch className="w-3.5 h-3.5" />
              Forensic Data Lineage Graph (D3.js)
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">
              GraphQL → PostgreSQL 16 → Firestore
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {visibleNodes.length} Nodes · {visibleEdges.length} Dependencies
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            End-to-End Forensic Query Dependencies, SQL Joins &amp; Dual-Store Sync Topology
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Hover or click any GraphQL resolver, PostgreSQL table, or Firestore collection to trace its full upstream and downstream forensic lineage. Drag or scroll inside the canvas to pan and zoom.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="relative w-full sm:w-52">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter node or column..."
              aria-label="Filter data lineage nodes"
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
            />
          </div>
          <button
            type="button"
            onClick={() => resetZoomRef.current?.()}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-mono flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Zoom
          </button>
        </div>
      </div>

      {/* Forensic Flow Preset Toolbar + Legend */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1 mr-1">
            <Filter className="w-3 h-3 text-cyan-400" />
            Flow:
          </span>
          {PRESET_FILTERS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => setActivePreset(preset.id)}
              className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono transition-colors whitespace-nowrap cursor-pointer ${
                activePreset === preset.id
                  ? 'bg-cyan-500/15 border-cyan-500/60 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
          {(Object.entries(SEMANTIC_STYLE) as Array<[EdgeSemantic, { label: string; color: string }]>).map(
            ([k, st]) => (
              <span key={k} className="flex items-center gap-1.5">
                <span
                  className="inline-block w-3 h-0.5 rounded"
                  style={{ backgroundColor: st.color }}
                />
                <span>{st.label}</span>
              </span>
            )
          )}
        </div>
      </div>

      {/* 12-Column Split: Interactive D3 Canvas (8 cols) + Dependency Inspector (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8 bg-slate-950/70 border border-slate-800 rounded-lg overflow-hidden">
          <div ref={svgContainerRef} className="w-full min-h-[470px]" />
        </div>

        {/* Right: Node Lineage Inspector */}
        <div className="xl:col-span-4 bg-slate-950/70 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
          {inspectedNode ? (
            <>
              <div className="space-y-3">
                <div className="pb-3 border-b border-slate-800 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="flex items-center gap-1.5 font-semibold" style={{ color: LAYER_META[inspectedNode.layer].color }}>
                      {inspectedNode.layer === 'graphql' ? (
                        <Code2 className="w-3.5 h-3.5" />
                      ) : inspectedNode.layer === 'postgresql' ? (
                        <Database className="w-3.5 h-3.5" />
                      ) : (
                        <Flame className="w-3.5 h-3.5" />
                      )}
                      {LAYER_META[inspectedNode.layer].title}
                    </span>
                    <span className="text-slate-400 tabular-nums">{inspectedNode.typicalLatency}</span>
                  </div>
                  <h3 className="text-sm font-bold font-mono text-slate-100 break-all">
                    {inspectedNode.label}
                  </h3>
                  <p className="text-xs text-slate-400">{inspectedNode.subtitle}</p>
                </div>

                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-xs">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Schema / Payload Contract
                  </div>
                  <div className="font-mono text-[11px] text-cyan-200 leading-relaxed">
                    {inspectedNode.schemaSummary}
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-xs">
                  <div className="text-[10px] font-mono uppercase text-slate-500 flex items-center gap-1">
                    <ShieldCheck className="w-3 h-3 text-emerald-400" />
                    Access Control &amp; Integrity Boundary
                  </div>
                  <div className="text-[11px] text-slate-300 leading-relaxed">
                    {inspectedNode.securityBoundary}
                  </div>
                </div>

                {/* Upstream & Downstream Lists */}
                <div className="grid grid-cols-1 gap-2.5 text-xs">
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1">
                      <Layers className="w-3 h-3 text-cyan-400" />
                      Upstream Callers ({inspectedConnections.upstream.length})
                    </div>
                    {inspectedConnections.upstream.length === 0 ? (
                      <div className="text-[11px] font-mono text-slate-500 px-2 py-1">
                        Entrypoint resolver / root source
                      </div>
                    ) : (
                      <div className="space-y-1">
                        {inspectedConnections.upstream.map(({ edge, node }) => (
                          <button
                            key={edge.id}
                            type="button"
                            onClick={() => setSelectedNodeId(node.id)}
                            className="w-full px-2.5 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 flex items-center justify-between gap-2 text-left font-mono text-[11px] cursor-pointer"
                          >
                            <span className="text-slate-200 truncate">{node.label}</span>
                            <span className="text-cyan-400 shrink-0 text-[10px]">{edge.label}</span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1">
                      <ArrowRight className="w-3 h-3 text-emerald-400" />
                      Downstream Persistence ({inspectedConnections.downstream.length})
                    </div>
                    {inspectedConnections.downstream.length === 0 ? (
                      <div className="text-[11px] font-mono text-slate-500 px-2 py-1">
                        Terminal real-time store / archive
                      </div>
                    ) : (
                      <div className="space-y-1">
                        {inspectedConnections.downstream.map(({ edge, node }) => (
                          <button
                            key={edge.id}
                            type="button"
                            onClick={() => setSelectedNodeId(node.id)}
                            className="w-full px-2.5 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 flex items-center justify-between gap-2 text-left font-mono text-[11px] cursor-pointer"
                          >
                            <span className="text-slate-200 truncate">{node.label}</span>
                            <span className="text-emerald-400 shrink-0 text-[10px]">{edge.label}</span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-800 text-[11px] font-mono text-slate-500">
                Highlighted chain: {highlightedLineage.nodeSet.size} nodes · {highlightedLineage.edgeSet.size} edges
              </div>
            </>
          ) : (
            <div className="py-10 text-center text-xs text-slate-500 font-mono">
              Select a node in the Data Lineage Graph to inspect forensic query dependencies.
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
