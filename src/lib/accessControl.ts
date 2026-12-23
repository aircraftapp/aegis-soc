/**
 * AegisCore Unified RBAC + ABAC Policy Decision Point (PDP)
 * Aligned with NIST SP 800-162 (ABAC), XACML 3.0 Explicit Deny-Overrides,
 * and NIST SP 800-207 Zero Trust Architecture.
 *
 * Shared cleanly between the React client and Express server middleware.
 */

export type RbacRoleId =
  | 'SUPER_ADMIN'
  | 'SOC_LEAD'
  | 'NETOPS_ENGINEER'
  | 'OT_ICS_OPERATOR'
  | 'COMPLIANCE_AUDITOR'
  | 'READ_ONLY_ANALYST';

export type RbacPermission =
  | 'firewall:read'
  | 'firewall:mutate_rules'
  | 'firewall:kernel_block'
  | 'firewall:ot_lockdown'
  | 'edr:read'
  | 'edr:quarantine'
  | 'soar:read'
  | 'soar:execute_playbook'
  | 'pam:request_jit'
  | 'pam:approve_breakglass'
  | 'compliance:read'
  | 'compliance:submit_regulator'
  | 'legal:seal_evidence'
  | 'redteam:execute'
  | 'rbac:read'
  | 'rbac:manage_roles'
  | 'abac:manage_policies'
  | 'billing:manage';

export type SecurityClearance =
  | 'PUBLIC'
  | 'CONFIDENTIAL'
  | 'SECRET'
  | 'TOP_SECRET_NATO';

export type PolicySecurityZone = 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS' | 'GLOBAL';
export type SubjectDepartment = 'SOC' | 'NETOPS' | 'OT_ENG' | 'GRC_LEGAL' | 'EXEC';
export type ResourceCriticality = 'STANDARD' | 'HIGH' | 'TIER0_CRITICAL';
export type EnvGeoRegion = 'EU_SOVEREIGN' | 'US_ALLY' | 'UNTRUSTED_GEO';
export type EnvVpnPosture = 'PQC_WIREGUARD' | 'CORP_MTLS' | 'PUBLIC_UNTRUSTED';

export interface RbacRoleDefinition {
  id: RbacRoleId;
  label: string;
  shortLabel: string;
  description: string;
  tier: number; // 1 = highest privilege, 6 = lowest
  defaultClearance: SecurityClearance;
  defaultDepartment: SubjectDepartment;
  defaultZones: Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'>;
  permissions: RbacPermission[];
}

export interface AbacSubjectAttributes {
  uid: string;
  email: string;
  displayName: string;
  role: RbacRoleId;
  tenantId: string; // 'ALL' or specific tenant e.g. 'TENANT-EU-BANK-01'
  clearanceLevel: SecurityClearance;
  securityZones: Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'>;
  department: SubjectDepartment;
  mfaVerified: boolean;
  deviceTrustScore: number; // 0-100 TPM 2.0 posture
}

export interface AbacResourceAttributes {
  resourceType:
    | 'firewall'
    | 'edr'
    | 'soar'
    | 'pam'
    | 'compliance'
    | 'legal'
    | 'redteam'
    | 'rbac'
    | 'abac'
    | 'billing';
  resourceId?: string;
  tenantId: string; // 'ALL' or specific tenant
  securityZone: PolicySecurityZone;
  classification: SecurityClearance;
  criticality: ResourceCriticality;
}

export interface AbacEnvironmentAttributes {
  utcHour: number; // 0-23
  geoRegion: EnvGeoRegion;
  infoconLevel: 1 | 2 | 3 | 4 | 5;
  vpnPosture: EnvVpnPosture;
  maintenanceWindowOpen: boolean;
}

export type AbacConditionOperator =
  | 'eq'
  | 'neq'
  | 'gte'
  | 'lte'
  | 'in'
  | 'not_in'
  | 'contains'
  | 'not_contains';

export type AbacAttributeKey =
  | 'subject.role'
  | 'subject.tenantId'
  | 'subject.clearanceRank'
  | 'subject.department'
  | 'subject.mfaVerified'
  | 'subject.deviceTrustScore'
  | 'subject.securityZones'
  | 'resource.resourceType'
  | 'resource.tenantId'
  | 'resource.securityZone'
  | 'resource.classificationRank'
  | 'resource.criticality'
  | 'env.utcHour'
  | 'env.geoRegion'
  | 'env.infoconLevel'
  | 'env.vpnPosture'
  | 'env.maintenanceWindowOpen'
  | 'computed.tenantMismatch'
  | 'computed.clearanceInsufficient'
  | 'computed.zoneUnauthorized';

export interface AbacCondition {
  attribute: AbacAttributeKey;
  operator: AbacConditionOperator;
  value: string | number | boolean | string[];
}

export interface AbacPolicyRule {
  id: string;
  name: string;
  description: string;
  effect: 'DENY' | 'ALLOW';
  priority: number; // Lower runs first
  enabled: boolean;
  targetActions: Array<RbacPermission | '*'>;
  conditions: AbacCondition[];
  complianceRef?: string;
  isSystemDefault?: boolean;
}

export interface AbacRuleTrace {
  policyId: string;
  policyName: string;
  effect: 'DENY' | 'ALLOW';
  priority: number;
  applicable: boolean;
  matched: boolean;
  conditionResults: Array<{
    attribute: AbacAttributeKey;
    operator: AbacConditionOperator;
    expected: string;
    actual: string;
    passed: boolean;
  }>;
}

export interface AccessDecisionResult {
  decision: 'ALLOW' | 'DENY';
  reason: string;
  rbacGranted: boolean;
  combiningAlgorithm: 'DENY_OVERRIDES_XACML3';
  matchedDenyPolicies: string[];
  matchedAllowPolicies: string[];
  ruleTraces: AbacRuleTrace[];
  evaluatedAtUtc: string;
  latencyUs: number;
}

export interface AccessDecisionAuditRecord {
  id: string;
  decisionId: string;
  subjectEmail: string;
  subjectRole: RbacRoleId;
  action: RbacPermission;
  resourceType: AbacResourceAttributes['resourceType'];
  securityZone: PolicySecurityZone;
  tenantId: string;
  decision: 'ALLOW' | 'DENY';
  matchedPolicyId: string;
  reason: string;
  evaluatedAtUtc: string;
}

export type GovernanceAuditEventType =
  | 'ROLE_ASSIGNMENT'
  | 'PRIVILEGE_ESCALATION'
  | 'PERMISSION_OVERRIDE'
  | 'ABAC_CONDITION_CHANGE'
  | 'PERSONA_ASSUMED';

export type GovernanceAuditSeverity = 'INFO' | 'ELEVATED' | 'CRITICAL';

export interface RbacGovernanceAuditRecord {
  id: string;
  eventId: string;
  eventType: GovernanceAuditEventType;
  severity: GovernanceAuditSeverity;
  actorEmail: string;
  actorRole: RbacRoleId;
  targetPrincipal: string;
  previousState: string;
  newState: string;
  summary: string;
  policyRef: string;
  overrideFlag: boolean;
  escalationBlocked: boolean;
  occurredAtUtc: string;
  persisted?: boolean;
}

export interface LiveAbacConditionStatus {
  attribute: AbacAttributeKey;
  operator: AbacConditionOperator;
  expected: string;
  actual: string;
  matched: boolean;
}

export interface LiveAbacPolicyStatus {
  state: 'DISABLED' | 'TRIGGERED_DENY' | 'TRIGGERED_ALLOW' | 'ARMED';
  conditionStatuses: LiveAbacConditionStatus[];
  matchedCount: number;
  totalCount: number;
}

export interface OperatorRoleAssignment {
  id: string;
  assignmentId: string;
  subjectEmail: string;
  displayName: string;
  role: RbacRoleId;
  tenantId: string;
  clearanceLevel: SecurityClearance;
  securityZones: Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'>;
  department: SubjectDepartment;
  deviceTrustScore: number;
  mfaRequired: boolean;
  status: 'ACTIVE' | 'SUSPENDED';
  updatedAtLabel: string;
}

export const CLEARANCE_RANK: Record<SecurityClearance, number> = {
  PUBLIC: 1,
  CONFIDENTIAL: 2,
  SECRET: 3,
  TOP_SECRET_NATO: 4,
};

export const ALL_PERMISSIONS: Array<{
  id: RbacPermission;
  group: string;
  label: string;
  mutating: boolean;
}> = [
  { id: 'firewall:read', group: 'Firewall Fleet', label: 'View Firewalls & Rules', mutating: false },
  { id: 'firewall:mutate_rules', group: 'Firewall Fleet', label: 'Create / Edit Policy Rules', mutating: true },
  { id: 'firewall:kernel_block', group: 'Firewall Fleet', label: 'Inject Kernel / XDP Blocklists', mutating: true },
  { id: 'firewall:ot_lockdown', group: 'Firewall Fleet', label: 'Enforce IT/OT Microseg Lockdown', mutating: true },
  { id: 'edr:read', group: 'EDR / XDR', label: 'Inspect Endpoint Telemetry', mutating: false },
  { id: 'edr:quarantine', group: 'EDR / XDR', label: 'Quarantine Host / Kill Process', mutating: true },
  { id: 'soar:read', group: 'SOAR & Automation', label: 'View Playbooks & Briefings', mutating: false },
  { id: 'soar:execute_playbook', group: 'SOAR & Automation', label: 'Execute Autonomous Playbooks', mutating: true },
  { id: 'pam:request_jit', group: 'PAM & Zero Trust', label: 'Request JIT Elevation Session', mutating: true },
  { id: 'pam:approve_breakglass', group: 'PAM & Zero Trust', label: 'Approve 4-Eyes Break-Glass', mutating: true },
  { id: 'compliance:read', group: 'GRC & Legal', label: 'View DORA / NIS2 / Audit Logs', mutating: false },
  { id: 'compliance:submit_regulator', group: 'GRC & Legal', label: 'Submit Regulator Evidence', mutating: true },
  { id: 'legal:seal_evidence', group: 'GRC & Legal', label: 'Seal Legal Vault Exhibits', mutating: true },
  { id: 'redteam:execute', group: 'Adversarial Ops', label: 'Launch Red Team / TLPT Runs', mutating: true },
  { id: 'rbac:read', group: 'IAM Governance', label: 'Inspect RBAC/ABAC Policies', mutating: false },
  { id: 'rbac:manage_roles', group: 'IAM Governance', label: 'Assign Roles & Clearances', mutating: true },
  { id: 'abac:manage_policies', group: 'IAM Governance', label: 'Create / Edit ABAC Policies', mutating: true },
  { id: 'billing:manage', group: 'Executive & Billing', label: 'Manage Licensing & Orders', mutating: true },
];

export const MUTATING_PERMISSIONS: RbacPermission[] = ALL_PERMISSIONS.filter((p) => p.mutating).map(
  (p) => p.id
);

export const RBAC_ROLES: Record<RbacRoleId, RbacRoleDefinition> = {
  SUPER_ADMIN: {
    id: 'SUPER_ADMIN',
    label: 'Super Admin (Security Architect)',
    shortLabel: 'Super Admin',
    description:
      'Full sovereign authority across multi-tenant RBAC/ABAC governance, Tier-0 firewall kernels, PAM break-glass, and regulatory filings.',
    tier: 1,
    defaultClearance: 'TOP_SECRET_NATO',
    defaultDepartment: 'EXEC',
    defaultZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
    permissions: ALL_PERMISSIONS.map((p) => p.id),
  },
  SOC_LEAD: {
    id: 'SOC_LEAD',
    label: 'SOC Tier-3 Incident Commander',
    shortLabel: 'SOC Lead',
    description:
      'Leads active incident containment, SOAR playbooks, EDR host quarantine, firewall kernel blocks, and 4-eyes PAM approvals.',
    tier: 2,
    defaultClearance: 'SECRET',
    defaultDepartment: 'SOC',
    defaultZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
    permissions: [
      'firewall:read',
      'firewall:mutate_rules',
      'firewall:kernel_block',
      'firewall:ot_lockdown',
      'edr:read',
      'edr:quarantine',
      'soar:read',
      'soar:execute_playbook',
      'pam:request_jit',
      'pam:approve_breakglass',
      'compliance:read',
      'legal:seal_evidence',
      'redteam:execute',
      'rbac:read',
    ],
  },
  NETOPS_ENGINEER: {
    id: 'NETOPS_ENGINEER',
    label: 'NetOps & Firewall Engineer',
    shortLabel: 'NetOps Eng',
    description:
      'Manages perimeter OpenBSD PF, FreeBSD IPFW, Linux nftables, VXLAN/GENEVE overlays, and IT Campus / DMZ policies.',
    tier: 3,
    defaultClearance: 'CONFIDENTIAL',
    defaultDepartment: 'NETOPS',
    defaultZones: ['IT_CAMPUS', 'DMZ'],
    permissions: [
      'firewall:read',
      'firewall:mutate_rules',
      'firewall:kernel_block',
      'edr:read',
      'soar:read',
      'pam:request_jit',
      'compliance:read',
      'rbac:read',
    ],
  },
  OT_ICS_OPERATOR: {
    id: 'OT_ICS_OPERATOR',
    label: 'OT / ICS SCADA Operator',
    shortLabel: 'OT Operator',
    description:
      'Scoped strictly to Purdue L1–L3.5 OT Subnets and Industrial DMZ; can enforce OT lockdown during approved maintenance or crises.',
    tier: 4,
    defaultClearance: 'SECRET',
    defaultDepartment: 'OT_ENG',
    defaultZones: ['DMZ', 'OT_SUBNETS'],
    permissions: [
      'firewall:read',
      'firewall:ot_lockdown',
      'edr:read',
      'soar:read',
      'pam:request_jit',
      'compliance:read',
      'rbac:read',
    ],
  },
  COMPLIANCE_AUDITOR: {
    id: 'COMPLIANCE_AUDITOR',
    label: 'DORA / NIS2 Compliance Auditor',
    shortLabel: 'GRC Auditor',
    description:
      'Read-only oversight of security controls and policies with authority to submit sealed DORA/NIS2 regulatory dossiers.',
    tier: 5,
    defaultClearance: 'CONFIDENTIAL',
    defaultDepartment: 'GRC_LEGAL',
    defaultZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
    permissions: [
      'firewall:read',
      'edr:read',
      'soar:read',
      'compliance:read',
      'compliance:submit_regulator',
      'legal:seal_evidence',
      'rbac:read',
    ],
  },
  READ_ONLY_ANALYST: {
    id: 'READ_ONLY_ANALYST',
    label: 'SOC Tier-1 Read-Only Analyst',
    shortLabel: 'L1 Analyst',
    description:
      'Monitors live telemetry, threat intelligence, and policy hit counters with zero state-mutating privileges.',
    tier: 6,
    defaultClearance: 'PUBLIC',
    defaultDepartment: 'SOC',
    defaultZones: ['IT_CAMPUS'],
    permissions: ['firewall:read', 'edr:read', 'soar:read', 'compliance:read', 'rbac:read'],
  },
};

export const INITIAL_ABAC_POLICIES: AbacPolicyRule[] = [
  {
    id: 'ABAC-001',
    name: 'Zero-Trust TPM 2.0 Posture & FIDO2 MFA Gate',
    description:
      'Deny all state-mutating security operations if hardware TPM device trust score is below 80 or MFA is unverified.',
    effect: 'DENY',
    priority: 1,
    enabled: true,
    targetActions: MUTATING_PERMISSIONS,
    conditions: [{ attribute: 'subject.deviceTrustScore', operator: 'lte', value: 79 }],
    complianceRef: 'NIST SP 800-207 · NIS2 Art. 21',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-002',
    name: 'Mandatory Verified MFA for Privileged Mutations',
    description: 'Explicitly deny mutating operations when subject FIDO2 / email verification is absent.',
    effect: 'DENY',
    priority: 2,
    enabled: true,
    targetActions: MUTATING_PERMISSIONS,
    conditions: [{ attribute: 'subject.mfaVerified', operator: 'eq', value: false }],
    complianceRef: 'DORA Art. 9 · PCI-DSS v4.0.1 Req 8.4',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-003',
    name: 'Multi-Tenant VRF / VNI Isolation Boundary',
    description:
      'Block cross-tenant access whenever the operator tenant does not match the target resource tenant (unless Global ALL scope).',
    effect: 'DENY',
    priority: 3,
    enabled: true,
    targetActions: ['*'],
    conditions: [{ attribute: 'computed.tenantMismatch', operator: 'eq', value: true }],
    complianceRef: 'ISO/IEC 27001 A.8.3 · SecNumCloud 3.2',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-004',
    name: 'Bell-LaPadula Security Clearance Gate',
    description:
      'Deny read or write access when the subject clearance level is lower than the resource classification (PUBLIC < CONFIDENTIAL < SECRET < TOP_SECRET_NATO).',
    effect: 'DENY',
    priority: 4,
    enabled: true,
    targetActions: ['*'],
    conditions: [{ attribute: 'computed.clearanceInsufficient', operator: 'eq', value: true }],
    complianceRef: 'IGI 1300 · NATO Secret / EU Secret',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-005',
    name: 'EU Sovereign Geo-Fencing on Tier-0 Assets',
    description:
      'Deny access to TIER0_CRITICAL assets from untrusted geographic regions or unencrypted public networks.',
    effect: 'DENY',
    priority: 5,
    enabled: true,
    targetActions: ['*'],
    conditions: [
      { attribute: 'resource.criticality', operator: 'eq', value: 'TIER0_CRITICAL' },
      { attribute: 'env.geoRegion', operator: 'eq', value: 'UNTRUSTED_GEO' },
    ],
    complianceRef: 'ANSSI LPM · Sovereign Cloud EU',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-006',
    name: 'Security Zone Isolation (IT Campus / DMZ / OT Subnets)',
    description:
      'Block firewall rule changes or OT lockdowns if the operator is not authorized for the target security zone.',
    effect: 'DENY',
    priority: 6,
    enabled: true,
    targetActions: ['firewall:mutate_rules', 'firewall:kernel_block', 'firewall:ot_lockdown'],
    conditions: [{ attribute: 'computed.zoneUnauthorized', operator: 'eq', value: true }],
    complianceRef: 'IEC 62443-3-3 · Purdue Model',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-007',
    name: 'OT/ICS Change Freeze Outside Maintenance Window',
    description:
      'Prevent routine OT subnet firewall mutations outside approved maintenance windows unless INFOCON <= 2 cyber crisis is active.',
    effect: 'DENY',
    priority: 7,
    enabled: true,
    targetActions: ['firewall:mutate_rules', 'firewall:ot_lockdown'],
    conditions: [
      { attribute: 'resource.securityZone', operator: 'eq', value: 'OT_SUBNETS' },
      { attribute: 'env.maintenanceWindowOpen', operator: 'eq', value: false },
      { attribute: 'env.infoconLevel', operator: 'gte', value: 3 },
    ],
    complianceRef: 'ISA/IEC 62443 · NERC CIP-010',
    isSystemDefault: true,
  },
  {
    id: 'ABAC-008',
    name: 'Untrusted Network Public Wi-Fi Block on Mutating Ops',
    description:
      'Require PQC WireGuard or Corporate mTLS tunnel for all mutating control-plane actions.',
    effect: 'DENY',
    priority: 8,
    enabled: true,
    targetActions: MUTATING_PERMISSIONS,
    conditions: [{ attribute: 'env.vpnPosture', operator: 'eq', value: 'PUBLIC_UNTRUSTED' }],
    complianceRef: 'NIST SP 800-207 · FIPS 203 ML-KEM',
    isSystemDefault: true,
  },
];

export const INITIAL_ROLE_ASSIGNMENTS: OperatorRoleAssignment[] = [
  {
    id: 'ASG-001',
    assignmentId: 'ASG-001',
    subjectEmail: 'umoorjani.msv@gmail.com',
    displayName: 'Principal Security Architect',
    role: 'SUPER_ADMIN',
    tenantId: 'ALL',
    clearanceLevel: 'TOP_SECRET_NATO',
    securityZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
    department: 'EXEC',
    deviceTrustScore: 98,
    mfaRequired: true,
    status: 'ACTIVE',
    updatedAtLabel: 'Synced · Bootstrap Admin',
  },
  {
    id: 'ASG-002',
    assignmentId: 'ASG-002',
    subjectEmail: 'claire.dubois@aegiscore.eu',
    displayName: 'Claire Dubois (SOC L3 Lead)',
    role: 'SOC_LEAD',
    tenantId: 'TENANT-EU-BANK-01',
    clearanceLevel: 'SECRET',
    securityZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
    department: 'SOC',
    deviceTrustScore: 94,
    mfaRequired: true,
    status: 'ACTIVE',
    updatedAtLabel: 'Active Shift · Paris SOC',
  },
  {
    id: 'ASG-003',
    assignmentId: 'ASG-003',
    subjectEmail: 'markus.weber@aegiscore.eu',
    displayName: 'Markus Weber (NetOps PF/NFT)',
    role: 'NETOPS_ENGINEER',
    tenantId: 'TENANT-EU-BANK-01',
    clearanceLevel: 'CONFIDENTIAL',
    securityZones: ['IT_CAMPUS', 'DMZ'],
    department: 'NETOPS',
    deviceTrustScore: 91,
    mfaRequired: true,
    status: 'ACTIVE',
    updatedAtLabel: 'Active Shift · Frankfurt',
  },
  {
    id: 'ASG-004',
    assignmentId: 'ASG-004',
    subjectEmail: 'sofia.lindholm@grid-ot.eu',
    displayName: 'Sofia Lindholm (OT SCADA)',
    role: 'OT_ICS_OPERATOR',
    tenantId: 'TENANT-OT-GRID-02',
    clearanceLevel: 'SECRET',
    securityZones: ['DMZ', 'OT_SUBNETS'],
    department: 'OT_ENG',
    deviceTrustScore: 96,
    mfaRequired: true,
    status: 'ACTIVE',
    updatedAtLabel: 'Active Shift · Purdue L2',
  },
  {
    id: 'ASG-005',
    assignmentId: 'ASG-005',
    subjectEmail: 'henri.laurent@dora-audit.eu',
    displayName: 'Henri Laurent (DORA Auditor)',
    role: 'COMPLIANCE_AUDITOR',
    tenantId: 'ALL',
    clearanceLevel: 'CONFIDENTIAL',
    securityZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
    department: 'GRC_LEGAL',
    deviceTrustScore: 89,
    mfaRequired: true,
    status: 'ACTIVE',
    updatedAtLabel: 'External Auditor · Read/File',
  },
  {
    id: 'ASG-006',
    assignmentId: 'ASG-006',
    subjectEmail: 't1.observer@aegiscore.eu',
    displayName: 'Tier-1 SOC Observer',
    role: 'READ_ONLY_ANALYST',
    tenantId: 'TENANT-EU-BANK-01',
    clearanceLevel: 'PUBLIC',
    securityZones: ['IT_CAMPUS'],
    department: 'SOC',
    deviceTrustScore: 84,
    mfaRequired: true,
    status: 'ACTIVE',
    updatedAtLabel: 'Restricted · IT Campus Read',
  },
];

export const TENANT_OPTIONS = [
  { id: 'ALL', label: 'All Tenants (Global Control Plane)' },
  { id: 'TENANT-EU-BANK-01', label: 'TENANT-EU-BANK-01 (EuroClear Financial · VNI 10420)' },
  { id: 'TENANT-OT-GRID-02', label: 'TENANT-OT-GRID-02 (Nordic Energy SCADA · VNI 20880)' },
  { id: 'TENANT-DEFENSE-03', label: 'TENANT-DEFENSE-03 (Sovereign Defense Enclave · VNI 30990)' },
] as const;

export function roleHasPermission(roleId: RbacRoleId, permission: RbacPermission): boolean {
  const def = RBAC_ROLES[roleId];
  return Boolean(def && def.permissions.includes(permission));
}

function resolveAttributeValue(
  key: AbacAttributeKey,
  subject: AbacSubjectAttributes,
  resource: AbacResourceAttributes,
  env: AbacEnvironmentAttributes
): string | number | boolean | string[] {
  switch (key) {
    case 'subject.role':
      return subject.role;
    case 'subject.tenantId':
      return subject.tenantId;
    case 'subject.clearanceRank':
      return CLEARANCE_RANK[subject.clearanceLevel];
    case 'subject.department':
      return subject.department;
    case 'subject.mfaVerified':
      return subject.mfaVerified;
    case 'subject.deviceTrustScore':
      return subject.deviceTrustScore;
    case 'subject.securityZones':
      return subject.securityZones;
    case 'resource.resourceType':
      return resource.resourceType;
    case 'resource.tenantId':
      return resource.tenantId;
    case 'resource.securityZone':
      return resource.securityZone;
    case 'resource.classificationRank':
      return CLEARANCE_RANK[resource.classification];
    case 'resource.criticality':
      return resource.criticality;
    case 'env.utcHour':
      return env.utcHour;
    case 'env.geoRegion':
      return env.geoRegion;
    case 'env.infoconLevel':
      return env.infoconLevel;
    case 'env.vpnPosture':
      return env.vpnPosture;
    case 'env.maintenanceWindowOpen':
      return env.maintenanceWindowOpen;
    case 'computed.tenantMismatch':
      return (
        subject.tenantId !== 'ALL' &&
        resource.tenantId !== 'ALL' &&
        subject.tenantId !== resource.tenantId
      );
    case 'computed.clearanceInsufficient':
      return CLEARANCE_RANK[subject.clearanceLevel] < CLEARANCE_RANK[resource.classification];
    case 'computed.zoneUnauthorized':
      return (
        resource.securityZone !== 'GLOBAL' &&
        !subject.securityZones.includes(resource.securityZone)
      );
  }
}

function evaluateCondition(
  actual: string | number | boolean | string[],
  operator: AbacConditionOperator,
  expected: string | number | boolean | string[]
): boolean {
  switch (operator) {
    case 'eq':
      return String(actual) === String(expected);
    case 'neq':
      return String(actual) !== String(expected);
    case 'gte':
      return Number(actual) >= Number(expected);
    case 'lte':
      return Number(actual) <= Number(expected);
    case 'in': {
      const list = Array.isArray(expected)
        ? expected
        : String(expected)
            .split(',')
            .map((s) => s.trim());
      return list.includes(String(actual));
    }
    case 'not_in': {
      const list = Array.isArray(expected)
        ? expected
        : String(expected)
            .split(',')
            .map((s) => s.trim());
      return !list.includes(String(actual));
    }
    case 'contains':
      return Array.isArray(actual)
        ? actual.includes(String(expected))
        : String(actual).includes(String(expected));
    case 'not_contains':
      return Array.isArray(actual)
        ? !actual.includes(String(expected))
        : !String(actual).includes(String(expected));
  }
}

/**
 * Evaluates a single ABAC attribute condition live against the active subject,
 * representative resource context, and runtime environment for real-time UI indicators.
 */
export function evaluateSingleAbacCondition(
  condition: AbacCondition,
  subject: AbacSubjectAttributes,
  resource: AbacResourceAttributes,
  environment: AbacEnvironmentAttributes
): LiveAbacConditionStatus {
  const actual = resolveAttributeValue(condition.attribute, subject, resource, environment);
  const matched = evaluateCondition(actual, condition.operator, condition.value);
  return {
    attribute: condition.attribute,
    operator: condition.operator,
    expected: Array.isArray(condition.value) ? condition.value.join(', ') : String(condition.value),
    actual: Array.isArray(actual) ? actual.join(', ') : String(actual),
    matched,
  };
}

/**
 * Evaluates an ABAC policy card's live status against the current session context
 * so ABAC Studio cards and condition chips reflect real-time pulsing triggers.
 */
export function evaluatePolicyLiveStatus(
  policy: AbacPolicyRule,
  subject: AbacSubjectAttributes,
  resource: AbacResourceAttributes,
  environment: AbacEnvironmentAttributes
): LiveAbacPolicyStatus {
  const conditionStatuses = policy.conditions.map((cond) =>
    evaluateSingleAbacCondition(cond, subject, resource, environment)
  );
  const matchedCount = conditionStatuses.filter((c) => c.matched).length;
  const totalCount = conditionStatuses.length;

  if (!policy.enabled) {
    return {
      state: 'DISABLED',
      conditionStatuses,
      matchedCount,
      totalCount,
    };
  }

  const allMatched = totalCount > 0 && matchedCount === totalCount;
  if (allMatched) {
    return {
      state: policy.effect === 'DENY' ? 'TRIGGERED_DENY' : 'TRIGGERED_ALLOW',
      conditionStatuses,
      matchedCount,
      totalCount,
    };
  }

  return {
    state: 'ARMED',
    conditionStatuses,
    matchedCount,
    totalCount,
  };
}

/**
 * Core Hybrid RBAC + ABAC Policy Decision Point (XACML 3.0 Explicit Deny-Overrides).
 */
export function evaluateAccessDecision(params: {
  subject: AbacSubjectAttributes;
  action: RbacPermission;
  resource: AbacResourceAttributes;
  environment: AbacEnvironmentAttributes;
  policies?: AbacPolicyRule[];
}): AccessDecisionResult {
  const startNs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const { subject, action, resource, environment } = params;
  const activePolicies = [...(params.policies ?? INITIAL_ABAC_POLICIES)]
    .filter((p) => p.enabled)
    .sort((a, b) => a.priority - b.priority);

  const rbacGranted = roleHasPermission(subject.role, action);
  const matchedDenyPolicies: string[] = [];
  const matchedAllowPolicies: string[] = [];
  const ruleTraces: AbacRuleTrace[] = [];

  for (const policy of activePolicies) {
    const applicable =
      policy.targetActions.includes('*') || policy.targetActions.includes(action);

    if (!applicable) {
      ruleTraces.push({
        policyId: policy.id,
        policyName: policy.name,
        effect: policy.effect,
        priority: policy.priority,
        applicable: false,
        matched: false,
        conditionResults: [],
      });
      continue;
    }

    const conditionResults = policy.conditions.map((cond) => {
      const actual = resolveAttributeValue(cond.attribute, subject, resource, environment);
      const passed = evaluateCondition(actual, cond.operator, cond.value);
      return {
        attribute: cond.attribute,
        operator: cond.operator,
        expected: Array.isArray(cond.value) ? cond.value.join(', ') : String(cond.value),
        actual: Array.isArray(actual) ? actual.join(', ') : String(actual),
        passed,
      };
    });

    const matched = conditionResults.length > 0 && conditionResults.every((c) => c.passed);
    if (matched) {
      if (policy.effect === 'DENY') matchedDenyPolicies.push(policy.id);
      else matchedAllowPolicies.push(policy.id);
    }

    ruleTraces.push({
      policyId: policy.id,
      policyName: policy.name,
      effect: policy.effect,
      priority: policy.priority,
      applicable: true,
      matched,
      conditionResults,
    });
  }

  let decision: 'ALLOW' | 'DENY' = 'DENY';
  let reason = '';

  if (matchedDenyPolicies.length > 0) {
    const primaryDeny = activePolicies.find((p) => p.id === matchedDenyPolicies[0]);
    decision = 'DENY';
    reason = `Explicit ABAC DENY (${matchedDenyPolicies[0]}): ${
      primaryDeny?.name ?? 'Attribute policy violation'
    }`;
  } else if (rbacGranted) {
    decision = 'ALLOW';
    reason = `Permitted via RBAC role ${subject.role} (${action}) with 0 ABAC deny conflicts`;
  } else if (matchedAllowPolicies.length > 0) {
    const primaryAllow = activePolicies.find((p) => p.id === matchedAllowPolicies[0]);
    decision = 'ALLOW';
    reason = `Permitted via explicit ABAC ALLOW (${matchedAllowPolicies[0]}): ${
      primaryAllow?.name ?? 'Attribute exception'
    }`;
  } else {
    decision = 'DENY';
    reason = `RBAC Default-Deny: Role ${subject.role} lacks permission "${action}"`;
  }

  const elapsedMs = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startNs;

  return {
    decision,
    reason,
    rbacGranted,
    combiningAlgorithm: 'DENY_OVERRIDES_XACML3',
    matchedDenyPolicies,
    matchedAllowPolicies,
    ruleTraces,
    evaluatedAtUtc: new Date().toISOString(),
    latencyUs: Math.max(12, Math.round(elapsedMs * 1000)),
  };
}

/**
 * Generates an Open Policy Agent (OPA) Rego v1 policy bundle representing the active RBAC+ABAC state.
 */
export function exportAbacPoliciesAsRego(policies: AbacPolicyRule[]): string {
  const lines: string[] = [
    '# AegisCore XDR — Hybrid RBAC + ABAC Policy Bundle (OPA Rego v1)',
    '# Combining Algorithm: XACML 3.0 Explicit Deny-Overrides (NIST SP 800-162)',
    'package aegiscore.authz',
    '',
    'default allow := false',
    '',
    'allow if {',
    '  rbac_permitted',
    '  count(abac_deny) == 0',
    '}',
    '',
    'rbac_permitted if {',
    '  some perm in data.rbac_roles[input.subject.role].permissions',
    '  perm == input.action',
    '}',
    '',
  ];

  policies
    .filter((p) => p.enabled)
    .sort((a, b) => a.priority - b.priority)
    .forEach((p) => {
      const ruleHead = p.effect === 'DENY' ? `abac_deny contains "${p.id}" if {` : `abac_allow contains "${p.id}" if {`;
      lines.push(`# [${p.id}] P${p.priority}: ${p.name}`);
      lines.push(ruleHead);
      if (!p.targetActions.includes('*')) {
        lines.push(`  input.action in [${p.targetActions.map((a) => `"${a}"`).join(', ')}]`);
      }
      p.conditions.forEach((c) => {
        const val = typeof c.value === 'string' ? `"${c.value}"` : JSON.stringify(c.value);
        const opMap: Record<AbacConditionOperator, string> = {
          eq: '==',
          neq: '!=',
          gte: '>=',
          lte: '<=',
          in: 'in',
          not_in: '!=',
          contains: 'in',
          not_contains: '!=',
        };
        lines.push(`  input.${c.attribute} ${opMap[c.operator]} ${val}`);
      });
      lines.push('}');
      lines.push('');
    });

  return lines.join('\n');
}
