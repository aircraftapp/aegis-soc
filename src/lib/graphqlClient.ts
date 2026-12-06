// ============================================================================
// Type-Safe GraphQL Client for AegisCore SOC Dashboard Components
// Replaces fragmented multi-REST polling with single-roundtrip typed queries.
// ============================================================================

export interface SocOverviewSnapshotGql {
  generatedAtUtc: string;
  activeTransport: string;
  batchedQuerySavingsPct: number;
  forensicLedgerCount: number;
  relationalAssetCount: number;
  nsxPolicyCount: number;
  threatChainCount: number;
  redTeamExercisesCount: number;
  avgRedTeamDetectionPct: number;
  pqcCoveragePct: number;
  authenticatedScope: boolean;
}

export interface RelationalAssetGql {
  id: number;
  assetCode: string;
  hostname: string;
  ipAddress: string;
  assetTier: string;
  osPlatform: string;
  criticality: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
  ownerTeam: string;
  vulnerabilityCount: number;
  edrCoverage: boolean;
}

export interface RedTeamExerciseGql {
  id: number;
  exerciseCode: string;
  operationName: string;
  adversaryProfile: string;
  mitreTactics: string;
  targetScope: string;
  executionMode: 'PURPLE_TEAM_VALIDATE' | 'BLIND_RED_TEAM' | 'DORA_TLPT_AUDIT' | string;
  detectionRatePct: number;
  mttdSeconds: number;
  blockedSteps: number;
  totalSteps: number;
  status: 'COMPLETED' | 'REMEDIATION_REQUIRED' | string;
  createdAt: string;
}

export interface OpenSourceDbEngineGql {
  name: string;
  license: string;
  role: string;
  graphqlLayer: string;
}

export interface GraphQLResponse<TData> {
  data?: TData;
  errors?: Array<{ message: string }>;
  latencyMs: number;
}

export const SOC_OVERVIEW_BATCH_QUERY = `
query SocOverviewBatched($tier: String, $criticality: String) {
  socOverviewSnapshot {
    generatedAtUtc
    activeTransport
    batchedQuerySavingsPct
    forensicLedgerCount
    relationalAssetCount
    nsxPolicyCount
    threatChainCount
    redTeamExercisesCount
    avgRedTeamDetectionPct
    pqcCoveragePct
    authenticatedScope
  }
  relationalAssets(tier: $tier, criticality: $criticality) {
    id
    assetCode
    hostname
    ipAddress
    assetTier
    osPlatform
    criticality
    ownerTeam
    vulnerabilityCount
    edrCoverage
  }
  openSourceDatabases {
    name
    license
    role
    graphqlLayer
  }
}
`.trim();

export const RED_TEAM_STATE_QUERY = `
query RedTeamWorkspaceState {
  relationalAssets {
    id
    assetCode
    hostname
    ipAddress
    assetTier
    osPlatform
    criticality
    ownerTeam
    vulnerabilityCount
    edrCoverage
  }
  redTeamExercises {
    id
    exerciseCode
    operationName
    adversaryProfile
    mitreTactics
    targetScope
    executionMode
    detectionRatePct
    mttdSeconds
    blockedSteps
    totalSteps
    status
    createdAt
  }
}
`.trim();

export const LAUNCH_RED_TEAM_MUTATION = `
mutation LaunchRedTeamExercise($input: RedTeamExerciseInput!) {
  launchRedTeamExercise(input: $input) {
    id
    exerciseCode
    operationName
    adversaryProfile
    mitreTactics
    targetScope
    executionMode
    detectionRatePct
    mttdSeconds
    blockedSteps
    totalSteps
    status
    createdAt
  }
}
`.trim();

export const REGISTER_RELATIONAL_ASSET_MUTATION = `
mutation RegisterRelationalAsset($input: RelationalAssetInput!) {
  registerRelationalAsset(input: $input) {
    id
    assetCode
    hostname
    ipAddress
    assetTier
    osPlatform
    criticality
    ownerTeam
    vulnerabilityCount
    edrCoverage
  }
}
`.trim();

export async function executeGraphQL<
  TData,
  TVariables extends Record<string, unknown> = Record<string, unknown>
>(
  query: string,
  variables?: TVariables,
  idToken?: string | null
): Promise<GraphQLResponse<TData>> {
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (idToken) {
    headers.Authorization = `Bearer ${idToken}`;
  }

  const response = await fetch('/api/graphql', {
    method: 'POST',
    headers,
    body: JSON.stringify({ query, variables: variables ?? {} }),
  });

  const elapsed = Math.max(
    1,
    Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
  );

  const payload = await response.json();
  if (!response.ok || (Array.isArray(payload.errors) && payload.errors.length > 0)) {
    const errMsg =
      payload?.errors?.[0]?.message ||
      payload?.error ||
      `GraphQL request failed (HTTP ${response.status})`;
    return {
      data: payload.data,
      errors: [{ message: errMsg }],
      latencyMs: elapsed,
    };
  }

  return {
    data: payload.data as TData,
    latencyMs: elapsed,
  };
}
