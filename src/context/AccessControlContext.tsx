import React, { createContext, useContext, useState, useEffect, useCallback, useMemo, useRef } from 'react';
import {
  collection,
  doc,
  setDoc,
  updateDoc,
  deleteDoc,
  getDoc,
  query,
  where,
  limit,
  onSnapshot,
  serverTimestamp,
} from 'firebase/firestore';
import {
  db,
  OperationType,
  handleFirestoreError,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import { useFirebase } from './FirebaseContext';
import {
  AbacAttributeKey,
  AbacConditionOperator,
  AbacEnvironmentAttributes,
  AbacPolicyRule,
  AbacResourceAttributes,
  AbacSubjectAttributes,
  AccessDecisionAuditRecord,
  AccessDecisionResult,
  CLEARANCE_RANK,
  GovernanceAuditEventType,
  GovernanceAuditSeverity,
  INITIAL_ABAC_POLICIES,
  INITIAL_ROLE_ASSIGNMENTS,
  OperatorRoleAssignment,
  PolicySecurityZone,
  RBAC_ROLES,
  RbacGovernanceAuditRecord,
  RbacPermission,
  RbacRoleId,
  SecurityClearance,
  SubjectDepartment,
  evaluateAccessDecision,
} from '../lib/accessControl';

const BOOTSTRAP_ADMIN_EMAIL = 'umoorjani.msv@gmail.com';

export interface ServerPdpVerificationResult {
  ok: boolean;
  serverEnforced: boolean;
  verifiedEmail?: string;
  authoritativeSubject?: AbacSubjectAttributes;
  result?: AccessDecisionResult;
  error?: string;
}

export interface CreateAbacPolicyInput {
  name: string;
  description: string;
  effect: 'DENY' | 'ALLOW';
  priority: number;
  targetAction: RbacPermission | '*';
  conditionAttribute: AbacAttributeKey;
  conditionOperator: AbacConditionOperator;
  conditionValue: string;
  complianceRef: string;
}

export interface UpsertRoleAssignmentInput {
  assignmentId?: string;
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
}

export interface GovernanceTransitionMarker {
  kind: 'ROLE' | 'ABAC' | 'PERSONA' | 'AUDIT';
  targetId: string;
  timestamp: number;
}

export interface RecordGovernanceEventInput {
  eventType: GovernanceAuditEventType;
  severity: GovernanceAuditSeverity;
  targetPrincipal: string;
  previousState: string;
  newState: string;
  summary: string;
  policyRef?: string;
  overrideFlag?: boolean;
  escalationBlocked?: boolean;
  actorEmailOverride?: string;
  actorRoleOverride?: RbacRoleId;
}

interface AccessControlContextValue {
  activeSubject: AbacSubjectAttributes;
  activeAssignmentId: string;
  environment: AbacEnvironmentAttributes;
  roleAssignments: OperatorRoleAssignment[];
  persistedAssignmentIds: Set<string>;
  abacPolicies: AbacPolicyRule[];
  persistedPolicyIds: Set<string>;
  decisionLogs: AccessDecisionAuditRecord[];
  governanceAuditEvents: RbacGovernanceAuditRecord[];
  lastTransition: GovernanceTransitionMarker | null;
  unreadGovernanceCount: number;
  clearUnreadGovernanceCount: () => void;
  isFirestoreSynced: boolean;
  switchActivePersona: (assignmentId: string) => void;
  updateSubjectAttributes: (patch: Partial<AbacSubjectAttributes>) => void;
  updateEnvironment: (patch: Partial<AbacEnvironmentAttributes>) => void;
  upsertRoleAssignment: (input: UpsertRoleAssignmentInput) => Promise<{ id: string; persisted: boolean }>;
  deleteRoleAssignment: (assignmentId: string) => Promise<void>;
  createAbacPolicy: (input: CreateAbacPolicyInput) => Promise<{ id: string; persisted: boolean }>;
  toggleAbacPolicy: (policyId: string, enabled: boolean) => Promise<void>;
  deleteAbacPolicy: (policyId: string) => Promise<void>;
  recordGovernanceEvent: (input: RecordGovernanceEventInput) => RbacGovernanceAuditRecord;
  evaluateAndLogAccess: (
    action: RbacPermission,
    resource: AbacResourceAttributes,
    options?: {
      subjectOverride?: AbacSubjectAttributes;
      environmentOverride?: AbacEnvironmentAttributes;
      persistAudit?: boolean;
    }
  ) => AccessDecisionResult;
  verifyWithServerPdp: (params: {
    action: RbacPermission;
    resource: AbacResourceAttributes;
    environment: AbacEnvironmentAttributes;
    simulateSubject?: AbacSubjectAttributes;
  }) => Promise<ServerPdpVerificationResult>;
}

const DEFAULT_SUBJECT: AbacSubjectAttributes = {
  uid: 'local-principal',
  email: BOOTSTRAP_ADMIN_EMAIL,
  displayName: 'Principal Security Architect',
  role: 'SUPER_ADMIN',
  tenantId: 'ALL',
  clearanceLevel: 'TOP_SECRET_NATO',
  securityZones: ['IT_CAMPUS', 'DMZ', 'OT_SUBNETS'],
  department: 'EXEC',
  mfaVerified: true,
  deviceTrustScore: 98,
};

const DEFAULT_ENVIRONMENT: AbacEnvironmentAttributes = {
  utcHour: new Date().getUTCHours(),
  geoRegion: 'EU_SOVEREIGN',
  infoconLevel: 3,
  vpnPosture: 'PQC_WIREGUARD',
  maintenanceWindowOpen: true,
};

const INITIAL_SEED_DECISIONS: AccessDecisionAuditRecord[] = [
  {
    id: 'DEC-SEED-001',
    decisionId: 'DEC-SEED-001',
    subjectEmail: 'umoorjani.msv@gmail.com',
    subjectRole: 'SUPER_ADMIN',
    action: 'firewall:kernel_block',
    resourceType: 'firewall',
    securityZone: 'IT_CAMPUS',
    tenantId: 'TENANT-EU-BANK-01',
    decision: 'ALLOW',
    matchedPolicyId: 'RBAC-ALLOW',
    reason: 'Permitted via RBAC role SUPER_ADMIN (firewall:kernel_block) with 0 ABAC deny conflicts',
    evaluatedAtUtc: '2026-12-23T00:54:12.000Z',
  },
  {
    id: 'DEC-SEED-002',
    decisionId: 'DEC-SEED-002',
    subjectEmail: 'markus.weber@aegiscore.eu',
    subjectRole: 'NETOPS_ENGINEER',
    action: 'firewall:ot_lockdown',
    resourceType: 'firewall',
    securityZone: 'OT_SUBNETS',
    tenantId: 'TENANT-OT-GRID-02',
    decision: 'DENY',
    matchedPolicyId: 'ABAC-003',
    reason: 'Explicit ABAC DENY (ABAC-003): Multi-Tenant VRF / VNI Isolation Boundary',
    evaluatedAtUtc: '2026-12-23T00:49:05.000Z',
  },
  {
    id: 'DEC-SEED-003',
    decisionId: 'DEC-SEED-003',
    subjectEmail: 't1.observer@aegiscore.eu',
    subjectRole: 'READ_ONLY_ANALYST',
    action: 'firewall:mutate_rules',
    resourceType: 'firewall',
    securityZone: 'DMZ',
    tenantId: 'TENANT-EU-BANK-01',
    decision: 'DENY',
    matchedPolicyId: 'ABAC-006',
    reason: 'Explicit ABAC DENY (ABAC-006): Security Zone Isolation (IT Campus / DMZ / OT Subnets)',
    evaluatedAtUtc: '2026-12-23T00:41:33.000Z',
  },
  {
    id: 'DEC-SEED-004',
    decisionId: 'DEC-SEED-004',
    subjectEmail: 'sofia.lindholm@grid-ot.eu',
    subjectRole: 'OT_ICS_OPERATOR',
    action: 'firewall:ot_lockdown',
    resourceType: 'firewall',
    securityZone: 'OT_SUBNETS',
    tenantId: 'TENANT-OT-GRID-02',
    decision: 'ALLOW',
    matchedPolicyId: 'RBAC-ALLOW',
    reason: 'Permitted via RBAC role OT_ICS_OPERATOR (firewall:ot_lockdown) with 0 ABAC deny conflicts',
    evaluatedAtUtc: '2026-12-23T00:35:19.000Z',
  },
];

const INITIAL_GOVERNANCE_AUDIT_EVENTS: RbacGovernanceAuditRecord[] = [
  {
    id: 'GOV-SEED-001',
    eventId: 'GOV-SEED-001',
    eventType: 'PRIVILEGE_ESCALATION',
    severity: 'CRITICAL',
    actorEmail: 't1.observer@aegiscore.eu',
    actorRole: 'READ_ONLY_ANALYST',
    targetPrincipal: 't1.observer@aegiscore.eu (ASG-006)',
    previousState: 'READ_ONLY_ANALYST · PUBLIC · [IT_CAMPUS]',
    newState: 'BLOCKED → SUPER_ADMIN · TOP_SECRET_NATO (clamped to SOC_LEAD)',
    summary:
      'Blocked unauthorized self-escalation attempt to SUPER_ADMIN / TOP_SECRET_NATO clearance; anti-escalation guardrail enforced.',
    policyRef: 'Firestore Rule #17 · NIST SP 800-53 AC-6(5)',
    overrideFlag: false,
    escalationBlocked: true,
    occurredAtUtc: '2026-12-23T00:58:42.000Z',
    persisted: false,
  },
  {
    id: 'GOV-SEED-002',
    eventId: 'GOV-SEED-002',
    eventType: 'PERMISSION_OVERRIDE',
    severity: 'CRITICAL',
    actorEmail: 'umoorjani.msv@gmail.com',
    actorRole: 'SUPER_ADMIN',
    targetPrincipal: 'ABAC-007 · OT/ICS Change Freeze Guardrail',
    previousState: 'DENY Guardrail ENABLED (OT_SUBNETS locked outside maintenance)',
    newState: 'OVERRIDE ACTIVE · Guardrail suspended for emergency SCADA isolation',
    summary:
      'Break-glass permission override suspended OT/ICS Change Freeze guardrail (ABAC-007) during INFOCON 2 containment drill.',
    policyRef: 'ABAC-007 · ISA/IEC 62443 · PAM 4-Eyes',
    overrideFlag: true,
    escalationBlocked: false,
    occurredAtUtc: '2026-12-23T00:52:19.000Z',
    persisted: false,
  },
  {
    id: 'GOV-SEED-003',
    eventId: 'GOV-SEED-003',
    eventType: 'PRIVILEGE_ESCALATION',
    severity: 'ELEVATED',
    actorEmail: 'umoorjani.msv@gmail.com',
    actorRole: 'SUPER_ADMIN',
    targetPrincipal: 'markus.weber@aegiscore.eu (ASG-003)',
    previousState: 'NETOPS_ENGINEER (Tier 3) · CONFIDENTIAL · [IT_CAMPUS, DMZ]',
    newState: 'SOC_LEAD (Tier 2) · SECRET · [IT_CAMPUS, DMZ, OT_SUBNETS] (JIT 30m)',
    summary:
      'Authorized JIT privilege elevation from Tier-3 NetOps Engineer to Tier-2 SOC Incident Commander for Frankfurt VXLAN remediation.',
    policyRef: 'DORA Art. 9 · PAM JIT Session',
    overrideFlag: false,
    escalationBlocked: false,
    occurredAtUtc: '2026-12-23T00:46:11.000Z',
    persisted: false,
  },
  {
    id: 'GOV-SEED-004',
    eventId: 'GOV-SEED-004',
    eventType: 'ROLE_ASSIGNMENT',
    severity: 'INFO',
    actorEmail: 'umoorjani.msv@gmail.com',
    actorRole: 'SUPER_ADMIN',
    targetPrincipal: 'claire.dubois@aegiscore.eu (ASG-002)',
    previousState: 'Unassigned · Pending Shift Handover',
    newState: 'ACTIVE · SOC_LEAD · SECRET · TENANT-EU-BANK-01 · TPM 94',
    summary:
      'Provisioned active Paris SOC shift assignment with verified FIDO2 MFA and full IT Campus / DMZ / OT Subnets telemetry access.',
    policyRef: 'ISO/IEC 27001 A.5.15 · RBAC Matrix',
    overrideFlag: false,
    escalationBlocked: false,
    occurredAtUtc: '2026-12-23T00:39:04.000Z',
    persisted: false,
  },
  {
    id: 'GOV-SEED-005',
    eventId: 'GOV-SEED-005',
    eventType: 'ABAC_CONDITION_CHANGE',
    severity: 'INFO',
    actorEmail: 'umoorjani.msv@gmail.com',
    actorRole: 'SUPER_ADMIN',
    targetPrincipal: 'ABAC-001 · Zero-Trust TPM 2.0 Posture Gate',
    previousState: 'subject.deviceTrustScore <= 74 (Legacy threshold)',
    newState: 'subject.deviceTrustScore <= 79 (Hardened NIST 800-207 baseline)',
    summary:
      'Tightened hardware TPM 2.0 attestation condition across all state-mutating firewall, EDR, and SOAR actions.',
    policyRef: 'ABAC-001 · NIST SP 800-207',
    overrideFlag: false,
    escalationBlocked: false,
    occurredAtUtc: '2026-12-23T00:31:50.000Z',
    persisted: false,
  },
  {
    id: 'GOV-SEED-006',
    eventId: 'GOV-SEED-006',
    eventType: 'ROLE_ASSIGNMENT',
    severity: 'INFO',
    actorEmail: 'umoorjani.msv@gmail.com',
    actorRole: 'SUPER_ADMIN',
    targetPrincipal: 'sofia.lindholm@grid-ot.eu (ASG-004)',
    previousState: 'Pending Purdue L2 Verification',
    newState: 'ACTIVE · OT_ICS_OPERATOR · SECRET · TENANT-OT-GRID-02 · [DMZ, OT_SUBNETS]',
    summary:
      'Assigned Nordic Energy SCADA operator to isolated OT Subnets and Industrial DMZ with TPM posture score 96.',
    policyRef: 'IEC 62443-3-3 · Purdue Model',
    overrideFlag: false,
    escalationBlocked: false,
    occurredAtUtc: '2026-12-23T00:22:15.000Z',
    persisted: false,
  },
];

function parseConditionValue(
  attribute: AbacAttributeKey,
  operator: AbacConditionOperator,
  raw: string
): string | number | boolean | string[] {
  const trimmed = raw.trim();
  if (operator === 'in' || operator === 'not_in') {
    return trimmed
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (
    attribute === 'subject.deviceTrustScore' ||
    attribute === 'subject.clearanceRank' ||
    attribute === 'resource.classificationRank' ||
    attribute === 'env.utcHour' ||
    attribute === 'env.infoconLevel'
  ) {
    const n = Number(trimmed);
    if (!Number.isNaN(n)) return n;
  }
  return trimmed;
}

const AccessControlContext = createContext<AccessControlContextValue>({
  activeSubject: DEFAULT_SUBJECT,
  activeAssignmentId: 'ASG-001',
  environment: DEFAULT_ENVIRONMENT,
  roleAssignments: INITIAL_ROLE_ASSIGNMENTS,
  persistedAssignmentIds: new Set(),
  abacPolicies: INITIAL_ABAC_POLICIES,
  persistedPolicyIds: new Set(),
  decisionLogs: INITIAL_SEED_DECISIONS,
  governanceAuditEvents: INITIAL_GOVERNANCE_AUDIT_EVENTS,
  lastTransition: null,
  unreadGovernanceCount: 0,
  clearUnreadGovernanceCount: () => {},
  isFirestoreSynced: false,
  switchActivePersona: () => {},
  updateSubjectAttributes: () => {},
  updateEnvironment: () => {},
  upsertRoleAssignment: async () => ({ id: '', persisted: false }),
  deleteRoleAssignment: async () => {},
  createAbacPolicy: async () => ({ id: '', persisted: false }),
  toggleAbacPolicy: async () => {},
  deleteAbacPolicy: async () => {},
  recordGovernanceEvent: () => INITIAL_GOVERNANCE_AUDIT_EVENTS[0],
  evaluateAndLogAccess: (action, resource) =>
    evaluateAccessDecision({
      subject: DEFAULT_SUBJECT,
      action,
      resource,
      environment: DEFAULT_ENVIRONMENT,
    }),
  verifyWithServerPdp: async () => ({
    ok: false,
    serverEnforced: false,
    error: 'Context not initialized',
  }),
});

export const AccessControlProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, authReady, isAdmin } = useFirebase();

  const [activeAssignmentId, setActiveAssignmentId] = useState<string>('ASG-001');
  const [activeSubject, setActiveSubject] = useState<AbacSubjectAttributes>(DEFAULT_SUBJECT);
  const [environment, setEnvironment] = useState<AbacEnvironmentAttributes>(DEFAULT_ENVIRONMENT);

  // Local + Firestore-hydrated state
  const [localRoleOverrides, setLocalRoleOverrides] = useState<OperatorRoleAssignment[]>([]);
  const [firestoreRoleAssignments, setFirestoreRoleAssignments] = useState<OperatorRoleAssignment[]>([]);
  const [deletedAssignmentIds, setDeletedAssignmentIds] = useState<Set<string>>(new Set());

  const [localAbacPolicies, setLocalAbacPolicies] = useState<AbacPolicyRule[]>([]);
  const [firestoreAbacPolicies, setFirestoreAbacPolicies] = useState<AbacPolicyRule[]>([]);
  const [systemPolicyEnabledMap, setSystemPolicyEnabledMap] = useState<Record<string, boolean>>({});
  const [deletedPolicyIds, setDeletedPolicyIds] = useState<Set<string>>(new Set());

  const [localDecisionLogs, setLocalDecisionLogs] = useState<AccessDecisionAuditRecord[]>(
    INITIAL_SEED_DECISIONS
  );
  const [firestoreDecisionLogs, setFirestoreDecisionLogs] = useState<AccessDecisionAuditRecord[]>([]);

  const [localGovernanceEvents, setLocalGovernanceEvents] = useState<RbacGovernanceAuditRecord[]>(
    INITIAL_GOVERNANCE_AUDIT_EVENTS
  );
  const [firestoreGovernanceEvents, setFirestoreGovernanceEvents] = useState<
    RbacGovernanceAuditRecord[]
  >([]);
  const [lastTransition, setLastTransition] = useState<GovernanceTransitionMarker | null>(null);
  const [unreadGovernanceCount, setUnreadGovernanceCount] = useState<number>(0);

  const activeSubjectRef = useRef(activeSubject);
  activeSubjectRef.current = activeSubject;
  const environmentRef = useRef(environment);
  environmentRef.current = environment;

  const isFirestoreSynced = Boolean(authReady && user && user.emailVerified);

  const triggerTransition = useCallback((kind: GovernanceTransitionMarker['kind'], targetId: string) => {
    setLastTransition({ kind, targetId, timestamp: Date.now() });
  }, []);

  const clearUnreadGovernanceCount = useCallback(() => {
    setUnreadGovernanceCount(0);
  }, []);

  // Sync active subject identity when signed-in Firebase user changes
  useEffect(() => {
    if (!authReady) return;
    if (user && user.emailVerified) {
      setActiveSubject((prev) => ({
        ...prev,
        uid: user.uid,
        email: user.email || prev.email,
        displayName: user.displayName || user.email?.split('@')[0] || prev.displayName,
        mfaVerified: Boolean(user.emailVerified),
      }));
    }
  }, [authReady, user]);

  // Firestore real-time subscriptions (auth-gated, owner-scoped, bounded with limit)
  useEffect(() => {
    if (!authReady || !user || !user.emailVerified) {
      setFirestoreRoleAssignments([]);
      setFirestoreAbacPolicies([]);
      setFirestoreDecisionLogs([]);
      setFirestoreGovernanceEvents([]);
      return;
    }

    const isBootstrap = user.email === BOOTSTRAP_ADMIN_EMAIL;

    // 1. rbacRoleAssignments
    const rolesPath = 'rbacRoleAssignments';
    const rolesQuery = isBootstrap
      ? query(collection(db, rolesPath), limit(50))
      : query(collection(db, rolesPath), where('ownerId', '==', user.uid), limit(50));

    const unsubRoles = onSnapshot(
      rolesQuery,
      (snapshot) => {
        const list: OperatorRoleAssignment[] = snapshot.docs.map((d) => {
          const data = d.data();
          const ts = data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : '';
          const zones = Array.isArray(data.securityZones)
            ? data.securityZones.filter(
                (z): z is 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS' =>
                  z === 'IT_CAMPUS' || z === 'DMZ' || z === 'OT_SUBNETS'
              )
            : (['IT_CAMPUS'] as Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'>);

          return {
            id: d.id,
            assignmentId: String(data.assignmentId || d.id),
            subjectEmail: String(data.subjectEmail || ''),
            displayName: String(data.displayName || ''),
            role: (data.role as RbacRoleId) || 'READ_ONLY_ANALYST',
            tenantId: String(data.tenantId || 'TENANT-EU-BANK-01'),
            clearanceLevel: (data.clearanceLevel as SecurityClearance) || 'CONFIDENTIAL',
            securityZones: zones.length > 0 ? zones : ['IT_CAMPUS'],
            department: (data.department as SubjectDepartment) || 'SOC',
            deviceTrustScore: Number(data.deviceTrustScore ?? 90),
            mfaRequired: Boolean(data.mfaRequired),
            status: data.status === 'SUSPENDED' ? 'SUSPENDED' : 'ACTIVE',
            updatedAtLabel: ts
              ? `Firestore · ${ts.replace('T', ' ').slice(0, 16)} UTC`
              : 'Firestore Synced',
          };
        });
        setFirestoreRoleAssignments(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, rolesPath);
      }
    );

    // 2. abacPolicies
    const policiesPath = 'abacPolicies';
    const policiesQuery = isBootstrap
      ? query(collection(db, policiesPath), limit(50))
      : query(collection(db, policiesPath), where('ownerId', '==', user.uid), limit(50));

    const unsubPolicies = onSnapshot(
      policiesQuery,
      (snapshot) => {
        const list: AbacPolicyRule[] = snapshot.docs.map((d) => {
          const data = d.data();
          const attr = (data.conditionAttribute as AbacAttributeKey) || 'subject.deviceTrustScore';
          const op = (data.conditionOperator as AbacConditionOperator) || 'eq';
          const rawVal = String(data.conditionValue ?? '');
          const target = String(data.targetAction || '*') as RbacPermission | '*';
          return {
            id: String(data.policyId || d.id),
            name: String(data.name || 'Custom ABAC Policy'),
            description: String(data.description || ''),
            effect: data.effect === 'ALLOW' ? 'ALLOW' : 'DENY',
            priority: Number(data.priority ?? 20),
            enabled: Boolean(data.enabled),
            targetActions: [target],
            conditions: [
              {
                attribute: attr,
                operator: op,
                value: parseConditionValue(attr, op, rawVal),
              },
            ],
            complianceRef: String(data.complianceRef || 'NIST SP 800-162'),
            isSystemDefault: false,
          };
        });
        setFirestoreAbacPolicies(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, policiesPath);
      }
    );

    // 3. accessDecisionLogs
    const decisionsPath = 'accessDecisionLogs';
    const decisionsQuery = isBootstrap
      ? query(collection(db, decisionsPath), limit(50))
      : query(collection(db, decisionsPath), where('ownerId', '==', user.uid), limit(50));

    const unsubDecisions = onSnapshot(
      decisionsQuery,
      (snapshot) => {
        const list: AccessDecisionAuditRecord[] = snapshot.docs.map((d) => {
          const data = d.data();
          const ts = data.createdAt?.toDate
            ? data.createdAt.toDate().toISOString()
            : new Date().toISOString();
          return {
            id: d.id,
            decisionId: String(data.decisionId || d.id),
            subjectEmail: String(data.subjectEmail || ''),
            subjectRole: (data.subjectRole as RbacRoleId) || 'READ_ONLY_ANALYST',
            action: (data.action as RbacPermission) || 'firewall:read',
            resourceType: (data.resourceType as AbacResourceAttributes['resourceType']) || 'firewall',
            securityZone: (data.securityZone as PolicySecurityZone) || 'IT_CAMPUS',
            tenantId: String(data.tenantId || 'ALL'),
            decision: data.decision === 'ALLOW' ? 'ALLOW' : 'DENY',
            matchedPolicyId: String(data.matchedPolicyId || 'RBAC'),
            reason: String(data.reason || ''),
            evaluatedAtUtc: ts,
          };
        });
        list.sort((a, b) => b.evaluatedAtUtc.localeCompare(a.evaluatedAtUtc));
        setFirestoreDecisionLogs(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, decisionsPath);
      }
    );

    // 4. rbacAuditEvents (real-time governance audit trail)
    const governancePath = 'rbacAuditEvents';
    const governanceQuery = isBootstrap
      ? query(collection(db, governancePath), limit(60))
      : query(collection(db, governancePath), where('ownerId', '==', user.uid), limit(60));

    const unsubGovernance = onSnapshot(
      governanceQuery,
      (snapshot) => {
        const list: RbacGovernanceAuditRecord[] = snapshot.docs.map((d) => {
          const data = d.data();
          const ts = data.createdAt?.toDate
            ? data.createdAt.toDate().toISOString()
            : new Date().toISOString();
          return {
            id: d.id,
            eventId: String(data.eventId || d.id),
            eventType: (data.eventType as GovernanceAuditEventType) || 'ROLE_ASSIGNMENT',
            severity: (data.severity as GovernanceAuditSeverity) || 'INFO',
            actorEmail: String(data.actorEmail || ''),
            actorRole: (data.actorRole as RbacRoleId) || 'READ_ONLY_ANALYST',
            targetPrincipal: String(data.targetPrincipal || ''),
            previousState: String(data.previousState || 'N/A'),
            newState: String(data.newState || 'N/A'),
            summary: String(data.summary || ''),
            policyRef: String(data.policyRef || 'NIST SP 800-162'),
            overrideFlag: Boolean(data.overrideFlag),
            escalationBlocked: Boolean(data.escalationBlocked),
            occurredAtUtc: ts,
            persisted: true,
          };
        });
        list.sort((a, b) => b.occurredAtUtc.localeCompare(a.occurredAtUtc));
        setFirestoreGovernanceEvents(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, governancePath);
      }
    );

    return () => {
      unsubRoles();
      unsubPolicies();
      unsubDecisions();
      unsubGovernance();
    };
  }, [authReady, user]);

  // Merged role assignments (initial seed + local edits + Firestore records)
  const persistedAssignmentIds = useMemo(
    () => new Set(firestoreRoleAssignments.map((r) => r.assignmentId)),
    [firestoreRoleAssignments]
  );

  const roleAssignments = useMemo(() => {
    const map = new Map<string, OperatorRoleAssignment>();
    for (const item of INITIAL_ROLE_ASSIGNMENTS) {
      if (!deletedAssignmentIds.has(item.assignmentId)) {
        map.set(item.assignmentId, item);
      }
    }
    for (const item of localRoleOverrides) {
      if (!deletedAssignmentIds.has(item.assignmentId)) {
        map.set(item.assignmentId, item);
      }
    }
    for (const item of firestoreRoleAssignments) {
      map.set(item.assignmentId, item);
    }
    return Array.from(map.values());
  }, [localRoleOverrides, firestoreRoleAssignments, deletedAssignmentIds]);

  // Merged ABAC policies (initial defaults + local edits + Firestore custom policies)
  const persistedPolicyIds = useMemo(
    () => new Set(firestoreAbacPolicies.map((p) => p.id)),
    [firestoreAbacPolicies]
  );

  const abacPolicies = useMemo(() => {
    const map = new Map<string, AbacPolicyRule>();
    for (const item of INITIAL_ABAC_POLICIES) {
      if (!deletedPolicyIds.has(item.id)) {
        const enabledOverride = systemPolicyEnabledMap[item.id];
        map.set(item.id, {
          ...item,
          enabled: enabledOverride !== undefined ? enabledOverride : item.enabled,
        });
      }
    }
    for (const item of localAbacPolicies) {
      if (!deletedPolicyIds.has(item.id)) {
        map.set(item.id, item);
      }
    }
    for (const item of firestoreAbacPolicies) {
      map.set(item.id, item);
    }
    return Array.from(map.values()).sort((a, b) => a.priority - b.priority);
  }, [localAbacPolicies, firestoreAbacPolicies, systemPolicyEnabledMap, deletedPolicyIds]);

  // Merged decision logs (Firestore + local, deduped by decisionId, newest first)
  const decisionLogs = useMemo(() => {
    const map = new Map<string, AccessDecisionAuditRecord>();
    for (const item of localDecisionLogs) {
      map.set(item.decisionId, item);
    }
    for (const item of firestoreDecisionLogs) {
      map.set(item.decisionId, item);
    }
    return Array.from(map.values())
      .sort((a, b) => b.evaluatedAtUtc.localeCompare(a.evaluatedAtUtc))
      .slice(0, 80);
  }, [localDecisionLogs, firestoreDecisionLogs]);

  // Merged real-time governance audit events (Firestore + local, deduped by eventId, newest first)
  const governanceAuditEvents = useMemo(() => {
    const map = new Map<string, RbacGovernanceAuditRecord>();
    for (const item of localGovernanceEvents) {
      map.set(item.eventId, item);
    }
    for (const item of firestoreGovernanceEvents) {
      map.set(item.eventId, item);
    }
    return Array.from(map.values())
      .sort((a, b) => b.occurredAtUtc.localeCompare(a.occurredAtUtc))
      .slice(0, 100);
  }, [localGovernanceEvents, firestoreGovernanceEvents]);

  const recordGovernanceEvent = useCallback(
    (input: RecordGovernanceEventInput): RbacGovernanceAuditRecord => {
      const eventId = sanitizeFirestoreId(
        `GOV-${Date.now()}-${Math.floor(Math.random() * 900 + 100)}`,
        'GOV'
      );
      const actor = activeSubjectRef.current;
      const actorEmail = truncateString(
        input.actorEmailOverride || user?.email || actor.email,
        160,
        'operator@aegiscore.eu'
      );
      const actorRole: RbacRoleId = input.actorRoleOverride || actor.role;

      const record: RbacGovernanceAuditRecord = {
        id: eventId,
        eventId,
        eventType: input.eventType,
        severity: input.severity,
        actorEmail,
        actorRole,
        targetPrincipal: truncateString(input.targetPrincipal, 160, 'Control Plane Principal'),
        previousState: truncateString(input.previousState, 240, 'Unassigned'),
        newState: truncateString(input.newState, 240, 'Updated'),
        summary: truncateString(input.summary, 400, 'Governance state changed'),
        policyRef: truncateString(input.policyRef || 'NIST SP 800-162', 120, 'NIST SP 800-162'),
        overrideFlag: Boolean(input.overrideFlag),
        escalationBlocked: Boolean(input.escalationBlocked),
        occurredAtUtc: new Date().toISOString(),
        persisted: Boolean(user && user.emailVerified),
      };

      setLocalGovernanceEvents((prev) => [record, ...prev.slice(0, 99)]);
      setUnreadGovernanceCount((prev) => Math.min(99, prev + 1));
      triggerTransition('AUDIT', eventId);

      if (user && user.emailVerified) {
        const path = `rbacAuditEvents/${eventId}`;
        void setDoc(doc(db, 'rbacAuditEvents', eventId), {
          ownerId: user.uid,
          eventId: record.eventId,
          eventType: record.eventType,
          severity: record.severity,
          actorEmail: record.actorEmail,
          actorRole: record.actorRole,
          targetPrincipal: record.targetPrincipal,
          previousState: record.previousState,
          newState: record.newState,
          summary: record.summary,
          policyRef: record.policyRef,
          overrideFlag: record.overrideFlag,
          escalationBlocked: record.escalationBlocked,
          createdAt: serverTimestamp(),
        }).catch((error) => {
          console.error('Failed to persist RBAC governance audit event:', path, error);
        });
      }

      return record;
    },
    [user, triggerTransition]
  );

  const switchActivePersona = useCallback(
    (assignmentId: string) => {
      const target = roleAssignments.find((r) => r.assignmentId === assignmentId);
      if (!target) return;
      const previous = activeSubjectRef.current;
      setActiveAssignmentId(target.assignmentId);
      setActiveSubject({
        uid: user?.uid || `persona-${target.assignmentId}`,
        email: target.subjectEmail,
        displayName: target.displayName,
        role: target.role,
        tenantId: target.tenantId,
        clearanceLevel: target.clearanceLevel,
        securityZones: [...target.securityZones],
        department: target.department,
        mfaVerified: target.mfaRequired,
        deviceTrustScore: target.deviceTrustScore,
      });
      triggerTransition('PERSONA', target.assignmentId);

      if (previous.email !== target.subjectEmail || previous.role !== target.role) {
        const elevated = RBAC_ROLES[target.role].tier < RBAC_ROLES[previous.role].tier;
        recordGovernanceEvent({
          eventType: 'PERSONA_ASSUMED',
          severity: elevated ? 'ELEVATED' : 'INFO',
          targetPrincipal: `${target.subjectEmail} (${target.assignmentId})`,
          previousState: `${previous.role} · ${previous.clearanceLevel} · ${previous.tenantId}`,
          newState: `${target.role} · ${target.clearanceLevel} · ${target.tenantId} · TPM ${target.deviceTrustScore}`,
          summary: `Active session persona switched from ${previous.role} to ${target.role} (${target.displayName}).`,
          policyRef: 'NIST SP 800-207 · Session Context',
        });
      }
    },
    [roleAssignments, user, triggerTransition, recordGovernanceEvent]
  );

  const updateSubjectAttributes = useCallback(
    (patch: Partial<AbacSubjectAttributes>) => {
      const prev = activeSubjectRef.current;
      const next = { ...prev, ...patch };
      setActiveSubject(next);
      triggerTransition('ABAC', 'LIVE_CONTEXT');

      // Record meaningful discrete posture shifts without flooding continuous slider drags
      if (patch.mfaVerified !== undefined && patch.mfaVerified !== prev.mfaVerified) {
        recordGovernanceEvent({
          eventType: 'ABAC_CONDITION_CHANGE',
          severity: patch.mfaVerified ? 'INFO' : 'ELEVATED',
          targetPrincipal: `${next.email} · Subject MFA Posture`,
          previousState: `subject.mfaVerified = ${String(prev.mfaVerified)}`,
          newState: `subject.mfaVerified = ${String(patch.mfaVerified)}`,
          summary: patch.mfaVerified
            ? 'Hardware FIDO2 / email MFA attestation restored on active operator session.'
            : 'Session MFA verification revoked; ABAC-002 DENY guardrail immediately armed for mutating operations.',
          policyRef: 'ABAC-002 · DORA Art. 9',
        });
      } else if (
        patch.deviceTrustScore !== undefined &&
        ((prev.deviceTrustScore >= 80 && patch.deviceTrustScore < 80) ||
          (prev.deviceTrustScore < 80 && patch.deviceTrustScore >= 80))
      ) {
        const degraded = patch.deviceTrustScore < 80;
        recordGovernanceEvent({
          eventType: 'ABAC_CONDITION_CHANGE',
          severity: degraded ? 'ELEVATED' : 'INFO',
          targetPrincipal: `${next.email} · TPM 2.0 Hardware Trust`,
          previousState: `subject.deviceTrustScore = ${prev.deviceTrustScore}/100`,
          newState: `subject.deviceTrustScore = ${patch.deviceTrustScore}/100`,
          summary: degraded
            ? `Endpoint TPM trust dropped below Zero-Trust threshold (${patch.deviceTrustScore} < 80); ABAC-001 DENY triggered.`
            : `Endpoint TPM trust recovered above Zero-Trust threshold (${patch.deviceTrustScore} >= 80); ABAC-001 cleared.`,
          policyRef: 'ABAC-001 · NIST SP 800-207',
        });
      } else if (patch.clearanceLevel !== undefined && patch.clearanceLevel !== prev.clearanceLevel) {
        const escalated = CLEARANCE_RANK[patch.clearanceLevel] > CLEARANCE_RANK[prev.clearanceLevel];
        recordGovernanceEvent({
          eventType: escalated ? 'PRIVILEGE_ESCALATION' : 'ABAC_CONDITION_CHANGE',
          severity: escalated ? 'ELEVATED' : 'INFO',
          targetPrincipal: `${next.email} · Bell-LaPadula Clearance`,
          previousState: `subject.clearanceLevel = ${prev.clearanceLevel}`,
          newState: `subject.clearanceLevel = ${patch.clearanceLevel}`,
          summary: escalated
            ? `Session clearance elevated from ${prev.clearanceLevel} to ${patch.clearanceLevel} in live PDP context.`
            : `Session clearance stepped down from ${prev.clearanceLevel} to ${patch.clearanceLevel}.`,
          policyRef: 'ABAC-004 · IGI 1300',
        });
      }
    },
    [triggerTransition, recordGovernanceEvent]
  );

  const updateEnvironment = useCallback(
    (patch: Partial<AbacEnvironmentAttributes>) => {
      const prev = environmentRef.current;
      const next = { ...prev, ...patch };
      setEnvironment(next);
      triggerTransition('ABAC', 'LIVE_CONTEXT');

      const changedKeys: string[] = [];
      const prevParts: string[] = [];
      const nextParts: string[] = [];
      let severity: GovernanceAuditSeverity = 'INFO';
      let policyRef = 'NIST SP 800-162 · Runtime Env';

      if (patch.geoRegion !== undefined && patch.geoRegion !== prev.geoRegion) {
        changedKeys.push('geoRegion');
        prevParts.push(`geo=${prev.geoRegion}`);
        nextParts.push(`geo=${patch.geoRegion}`);
        if (patch.geoRegion === 'UNTRUSTED_GEO') severity = 'ELEVATED';
        policyRef = 'ABAC-005 · EU Sovereign Geo-Fence';
      }
      if (patch.vpnPosture !== undefined && patch.vpnPosture !== prev.vpnPosture) {
        changedKeys.push('vpnPosture');
        prevParts.push(`vpn=${prev.vpnPosture}`);
        nextParts.push(`vpn=${patch.vpnPosture}`);
        if (patch.vpnPosture === 'PUBLIC_UNTRUSTED') severity = 'ELEVATED';
        policyRef = 'ABAC-008 · PQC WireGuard / mTLS';
      }
      if (
        patch.maintenanceWindowOpen !== undefined &&
        patch.maintenanceWindowOpen !== prev.maintenanceWindowOpen
      ) {
        changedKeys.push('maintenanceWindowOpen');
        prevParts.push(`otMaint=${prev.maintenanceWindowOpen ? 'OPEN' : 'CLOSED'}`);
        nextParts.push(`otMaint=${patch.maintenanceWindowOpen ? 'OPEN' : 'CLOSED'}`);
        policyRef = 'ABAC-007 · ISA/IEC 62443';
      }
      if (patch.infoconLevel !== undefined && patch.infoconLevel !== prev.infoconLevel) {
        changedKeys.push('infoconLevel');
        prevParts.push(`INFOCON=${prev.infoconLevel}`);
        nextParts.push(`INFOCON=${patch.infoconLevel}`);
        if (patch.infoconLevel <= 2) severity = 'ELEVATED';
        policyRef = 'ABAC-007 · Crisis Posture';
      }

      if (changedKeys.length > 0) {
        recordGovernanceEvent({
          eventType: 'ABAC_CONDITION_CHANGE',
          severity,
          targetPrincipal: `Environment Context (${changedKeys.join(', ')})`,
          previousState: prevParts.join(' · '),
          newState: nextParts.join(' · '),
          summary: `Live ABAC environmental condition updated (${prevParts.join(', ')} → ${nextParts.join(', ')}); all policy conditions re-evaluated in real time.`,
          policyRef,
        });
      }
    },
    [triggerTransition, recordGovernanceEvent]
  );

  const upsertRoleAssignment = useCallback(
    async (input: UpsertRoleAssignmentInput): Promise<{ id: string; persisted: boolean }> => {
      const assignmentId = sanitizeFirestoreId(
        input.assignmentId || `ASG-${Date.now().toString().slice(-6)}`,
        'ASG'
      );
      const existingRecord = roleAssignments.find((r) => r.assignmentId === assignmentId);
      const safeZones: Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'> =
        input.securityZones.length > 0 ? input.securityZones.slice(0, 3) : ['IT_CAMPUS'];
      const clampedScore = Math.max(0, Math.min(100, Math.round(input.deviceTrustScore)));

      // Respect Firestore anti-escalation rules for non-bootstrap admins
      const blockedRoleEscalation = !isAdmin && input.role === 'SUPER_ADMIN';
      const blockedClearanceEscalation = !isAdmin && input.clearanceLevel === 'TOP_SECRET_NATO';
      const escalationBlocked = blockedRoleEscalation || blockedClearanceEscalation;

      const effectiveRole: RbacRoleId = blockedRoleEscalation ? 'SOC_LEAD' : input.role;
      const effectiveClearance: SecurityClearance = blockedClearanceEscalation
        ? 'SECRET'
        : input.clearanceLevel;

      const nextRecord: OperatorRoleAssignment = {
        id: assignmentId,
        assignmentId,
        subjectEmail: truncateString(input.subjectEmail, 160, 'operator@aegiscore.eu'),
        displayName: truncateString(input.displayName, 120, 'Security Operator'),
        role: effectiveRole,
        tenantId: truncateString(input.tenantId, 64, 'TENANT-EU-BANK-01'),
        clearanceLevel: effectiveClearance,
        securityZones: safeZones,
        department: input.department,
        deviceTrustScore: clampedScore,
        mfaRequired: Boolean(input.mfaRequired),
        status: input.status,
        updatedAtLabel: user?.emailVerified ? 'Firestore Syncing...' : 'Local Session',
      };

      setDeletedAssignmentIds((prev) => {
        const next = new Set(prev);
        next.delete(assignmentId);
        return next;
      });
      setLocalRoleOverrides((prev) => {
        const filtered = prev.filter((r) => r.assignmentId !== assignmentId);
        return [nextRecord, ...filtered];
      });
      triggerTransition('ROLE', assignmentId);

      if (activeAssignmentId === assignmentId) {
        setActiveSubject((prev) => ({
          ...prev,
          email: nextRecord.subjectEmail,
          displayName: nextRecord.displayName,
          role: nextRecord.role,
          tenantId: nextRecord.tenantId,
          clearanceLevel: nextRecord.clearanceLevel,
          securityZones: nextRecord.securityZones,
          department: nextRecord.department,
          deviceTrustScore: nextRecord.deviceTrustScore,
          mfaVerified: nextRecord.mfaRequired,
        }));
      }

      // Determine governance event classification (Blocked Escalation vs Elevation vs Standard Role Assignment)
      const prevStateDesc = existingRecord
        ? `${existingRecord.status} · ${existingRecord.role} (Tier ${RBAC_ROLES[existingRecord.role].tier}) · ${existingRecord.clearanceLevel} · [${existingRecord.securityZones.join(', ')}]`
        : 'Unassigned Operator';
      const nextStateDesc = escalationBlocked
        ? `BLOCKED (${input.role}/${input.clearanceLevel}) → Clamped to ${effectiveRole} · ${effectiveClearance}`
        : `${nextRecord.status} · ${nextRecord.role} (Tier ${RBAC_ROLES[nextRecord.role].tier}) · ${nextRecord.clearanceLevel} · [${nextRecord.securityZones.join(', ')}]`;

      const isRoleEscalation =
        Boolean(existingRecord) &&
        (RBAC_ROLES[effectiveRole].tier < RBAC_ROLES[existingRecord!.role].tier ||
          CLEARANCE_RANK[effectiveClearance] > CLEARANCE_RANK[existingRecord!.clearanceLevel]);
      const isNewHighPriv =
        !existingRecord && (effectiveRole === 'SUPER_ADMIN' || effectiveClearance === 'TOP_SECRET_NATO');

      if (escalationBlocked) {
        recordGovernanceEvent({
          eventType: 'PRIVILEGE_ESCALATION',
          severity: 'CRITICAL',
          targetPrincipal: `${nextRecord.subjectEmail} (${assignmentId})`,
          previousState: prevStateDesc,
          newState: nextStateDesc,
          summary: `Anti-escalation guardrail blocked non-admin grant of ${input.role} / ${input.clearanceLevel} for ${nextRecord.displayName}; clamped to ${effectiveRole} (${effectiveClearance}).`,
          policyRef: 'Firestore Rule #17 · Anti-Escalation',
          escalationBlocked: true,
        });
      } else if (isRoleEscalation || isNewHighPriv) {
        recordGovernanceEvent({
          eventType: 'PRIVILEGE_ESCALATION',
          severity: effectiveRole === 'SUPER_ADMIN' ? 'CRITICAL' : 'ELEVATED',
          targetPrincipal: `${nextRecord.subjectEmail} (${assignmentId})`,
          previousState: prevStateDesc,
          newState: nextStateDesc,
          summary: existingRecord
            ? `Privilege elevated for ${nextRecord.displayName}: ${existingRecord.role} (${existingRecord.clearanceLevel}) → ${nextRecord.role} (${nextRecord.clearanceLevel}).`
            : `High-privilege assignment granted to ${nextRecord.displayName}: ${nextRecord.role} with ${nextRecord.clearanceLevel} clearance.`,
          policyRef: 'NIST SP 800-53 AC-6 · RBAC Governance',
        });
      } else {
        recordGovernanceEvent({
          eventType: 'ROLE_ASSIGNMENT',
          severity: nextRecord.status === 'SUSPENDED' ? 'ELEVATED' : 'INFO',
          targetPrincipal: `${nextRecord.subjectEmail} (${assignmentId})`,
          previousState: prevStateDesc,
          newState: nextStateDesc,
          summary: existingRecord
            ? `Updated RBAC assignment for ${nextRecord.displayName} (${nextRecord.role}, ${nextRecord.status}, TPM ${nextRecord.deviceTrustScore}).`
            : `Created new RBAC role assignment for ${nextRecord.displayName} (${nextRecord.role}, ${nextRecord.tenantId}).`,
          policyRef: 'ISO/IEC 27001 A.5.15 · RBAC Matrix',
        });
      }

      if (!user || !user.emailVerified) {
        return { id: assignmentId, persisted: false };
      }

      const path = `rbacRoleAssignments/${assignmentId}`;
      const ref = doc(db, 'rbacRoleAssignments', assignmentId);
      try {
        const existingSnap = await getDoc(ref);
        if (existingSnap.exists()) {
          await updateDoc(ref, {
            role: nextRecord.role,
            tenantId: nextRecord.tenantId,
            clearanceLevel: nextRecord.clearanceLevel,
            securityZones: nextRecord.securityZones,
            department: nextRecord.department,
            deviceTrustScore: nextRecord.deviceTrustScore,
            mfaRequired: nextRecord.mfaRequired,
            status: nextRecord.status,
            updatedAt: serverTimestamp(),
          });
        } else {
          await setDoc(ref, {
            ownerId: user.uid,
            assignmentId,
            subjectEmail: nextRecord.subjectEmail,
            displayName: nextRecord.displayName,
            role: nextRecord.role,
            tenantId: nextRecord.tenantId,
            clearanceLevel: nextRecord.clearanceLevel,
            securityZones: nextRecord.securityZones,
            department: nextRecord.department,
            deviceTrustScore: nextRecord.deviceTrustScore,
            mfaRequired: nextRecord.mfaRequired,
            status: nextRecord.status,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        }
        return { id: assignmentId, persisted: true };
      } catch (error) {
        handleFirestoreError(error, OperationType.WRITE, path);
      }
    },
    [user, isAdmin, activeAssignmentId, roleAssignments, triggerTransition, recordGovernanceEvent]
  );

  const deleteRoleAssignment = useCallback(
    async (assignmentId: string) => {
      const target = roleAssignments.find((r) => r.assignmentId === assignmentId);
      setDeletedAssignmentIds((prev) => new Set(prev).add(assignmentId));
      setLocalRoleOverrides((prev) => prev.filter((r) => r.assignmentId !== assignmentId));
      triggerTransition('ROLE', assignmentId);

      if (target) {
        recordGovernanceEvent({
          eventType: 'ROLE_ASSIGNMENT',
          severity: 'ELEVATED',
          targetPrincipal: `${target.subjectEmail} (${assignmentId})`,
          previousState: `${target.status} · ${target.role} · ${target.clearanceLevel}`,
          newState: 'REVOKED · Assignment Deleted',
          summary: `Revoked RBAC role assignment ${assignmentId} for ${target.displayName} (${target.role}).`,
          policyRef: 'NIST SP 800-53 AC-2(3) · Revocation',
        });
      }

      if (user?.emailVerified && persistedAssignmentIds.has(assignmentId)) {
        const path = `rbacRoleAssignments/${assignmentId}`;
        try {
          await deleteDoc(doc(db, 'rbacRoleAssignments', assignmentId));
        } catch (error) {
          handleFirestoreError(error, OperationType.DELETE, path);
        }
      }
    },
    [user, persistedAssignmentIds, roleAssignments, triggerTransition, recordGovernanceEvent]
  );

  const createAbacPolicy = useCallback(
    async (input: CreateAbacPolicyInput): Promise<{ id: string; persisted: boolean }> => {
      const policyId = sanitizeFirestoreId(
        `ABAC-CUSTOM-${Date.now().toString().slice(-5)}`,
        'ABAC'
      );
      const priority = Math.max(1, Math.min(1000, Math.round(input.priority || 15)));
      const name = truncateString(input.name, 160, 'Custom Attribute Rule');
      const description = truncateString(
        input.description,
        500,
        'Custom ABAC rule enforced by AegisCore PDP.'
      );
      const conditionValueStr = truncateString(input.conditionValue, 160, 'true');
      const complianceRef = truncateString(input.complianceRef, 120, 'NIST SP 800-162');

      const newRule: AbacPolicyRule = {
        id: policyId,
        name,
        description,
        effect: input.effect,
        priority,
        enabled: true,
        targetActions: [input.targetAction],
        conditions: [
          {
            attribute: input.conditionAttribute,
            operator: input.conditionOperator,
            value: parseConditionValue(
              input.conditionAttribute,
              input.conditionOperator,
              conditionValueStr
            ),
          },
        ],
        complianceRef,
        isSystemDefault: false,
      };

      setLocalAbacPolicies((prev) => [newRule, ...prev]);
      triggerTransition('ABAC', policyId);

      const isAllowOverride = input.effect === 'ALLOW';
      recordGovernanceEvent({
        eventType: isAllowOverride ? 'PERMISSION_OVERRIDE' : 'ABAC_CONDITION_CHANGE',
        severity: isAllowOverride ? 'ELEVATED' : 'INFO',
        targetPrincipal: `${policyId} · ${name}`,
        previousState: 'No custom policy rule',
        newState: `${input.effect} P${priority} · ${input.conditionAttribute} ${input.conditionOperator} ${conditionValueStr} → [${input.targetAction}]`,
        summary: isAllowOverride
          ? `Created explicit ABAC ALLOW permission override (${policyId}) granting ${input.targetAction} when ${input.conditionAttribute} ${input.conditionOperator} ${conditionValueStr}.`
          : `Created custom ABAC DENY guardrail (${policyId}) blocking ${input.targetAction} when ${input.conditionAttribute} ${input.conditionOperator} ${conditionValueStr}.`,
        policyRef: `${policyId} · ${complianceRef}`,
        overrideFlag: isAllowOverride,
      });

      if (!user || !user.emailVerified) {
        return { id: policyId, persisted: false };
      }

      const path = `abacPolicies/${policyId}`;
      try {
        await setDoc(doc(db, 'abacPolicies', policyId), {
          ownerId: user.uid,
          policyId,
          name,
          description,
          effect: input.effect,
          priority,
          enabled: true,
          targetAction: input.targetAction,
          conditionAttribute: input.conditionAttribute,
          conditionOperator: input.conditionOperator,
          conditionValue: conditionValueStr,
          complianceRef,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
        return { id: policyId, persisted: true };
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    },
    [user, triggerTransition, recordGovernanceEvent]
  );

  const toggleAbacPolicy = useCallback(
    async (policyId: string, enabled: boolean) => {
      const targetPolicy = abacPolicies.find((p) => p.id === policyId);
      const isSystem = INITIAL_ABAC_POLICIES.some((p) => p.id === policyId);
      if (isSystem) {
        setSystemPolicyEnabledMap((prev) => ({ ...prev, [policyId]: enabled }));
      } else {
        setLocalAbacPolicies((prev) =>
          prev.map((p) => (p.id === policyId ? { ...p, enabled } : p))
        );
      }
      triggerTransition('ABAC', policyId);

      if (targetPolicy) {
        const isDenySuspensionOverride = targetPolicy.effect === 'DENY' && !enabled;
        recordGovernanceEvent({
          eventType: isDenySuspensionOverride ? 'PERMISSION_OVERRIDE' : 'ABAC_CONDITION_CHANGE',
          severity: isDenySuspensionOverride
            ? targetPolicy.isSystemDefault
              ? 'CRITICAL'
              : 'ELEVATED'
            : 'INFO',
          targetPrincipal: `${targetPolicy.id} · ${targetPolicy.name}`,
          previousState: `${targetPolicy.effect} Policy ${targetPolicy.enabled ? 'ENABLED' : 'DISABLED'} (P${targetPolicy.priority})`,
          newState: `${targetPolicy.effect} Policy ${enabled ? 'ENABLED' : 'SUSPENDED / OVERRIDDEN'} (P${targetPolicy.priority})`,
          summary: isDenySuspensionOverride
            ? `Permission override suspended ${targetPolicy.isSystemDefault ? 'system ' : ''}ABAC DENY guardrail "${targetPolicy.name}" (${targetPolicy.id}).`
            : `${enabled ? 'Enabled' : 'Disabled'} ABAC ${targetPolicy.effect} policy "${targetPolicy.name}" (${targetPolicy.id}).`,
          policyRef: `${targetPolicy.id} · ${targetPolicy.complianceRef || 'NIST SP 800-162'}`,
          overrideFlag: isDenySuspensionOverride,
        });
      }

      if (user?.emailVerified && persistedPolicyIds.has(policyId)) {
        const path = `abacPolicies/${policyId}`;
        try {
          await updateDoc(doc(db, 'abacPolicies', policyId), {
            enabled,
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      }
    },
    [user, persistedPolicyIds, abacPolicies, triggerTransition, recordGovernanceEvent]
  );

  const deleteAbacPolicy = useCallback(
    async (policyId: string) => {
      const targetPolicy = abacPolicies.find((p) => p.id === policyId);
      setDeletedPolicyIds((prev) => new Set(prev).add(policyId));
      setLocalAbacPolicies((prev) => prev.filter((p) => p.id !== policyId));
      triggerTransition('ABAC', policyId);

      if (targetPolicy) {
        const isDenyRemoval = targetPolicy.effect === 'DENY';
        recordGovernanceEvent({
          eventType: isDenyRemoval ? 'PERMISSION_OVERRIDE' : 'ABAC_CONDITION_CHANGE',
          severity: isDenyRemoval ? 'ELEVATED' : 'INFO',
          targetPrincipal: `${targetPolicy.id} · ${targetPolicy.name}`,
          previousState: `${targetPolicy.effect} Policy ACTIVE (P${targetPolicy.priority})`,
          newState: 'DELETED · Removed from PDP Bundle',
          summary: `Removed custom ABAC ${targetPolicy.effect} rule "${targetPolicy.name}" (${targetPolicy.id}) from active policy engine.`,
          policyRef: `${targetPolicy.id} · ${targetPolicy.complianceRef || 'NIST SP 800-162'}`,
          overrideFlag: isDenyRemoval,
        });
      }

      if (user?.emailVerified && persistedPolicyIds.has(policyId)) {
        const path = `abacPolicies/${policyId}`;
        try {
          await deleteDoc(doc(db, 'abacPolicies', policyId));
        } catch (error) {
          handleFirestoreError(error, OperationType.DELETE, path);
        }
      }
    },
    [user, persistedPolicyIds, abacPolicies, triggerTransition, recordGovernanceEvent]
  );

  const evaluateAndLogAccess = useCallback(
    (
      action: RbacPermission,
      resource: AbacResourceAttributes,
      options?: {
        subjectOverride?: AbacSubjectAttributes;
        environmentOverride?: AbacEnvironmentAttributes;
        persistAudit?: boolean;
      }
    ): AccessDecisionResult => {
      const effectiveSubject = options?.subjectOverride ?? activeSubject;
      const effectiveEnv = options?.environmentOverride ?? environment;
      const result = evaluateAccessDecision({
        subject: effectiveSubject,
        action,
        resource,
        environment: effectiveEnv,
        policies: abacPolicies,
      });

      const decisionId = sanitizeFirestoreId(
        `DEC-${Date.now()}-${Math.floor(Math.random() * 900 + 100)}`,
        'DEC'
      );
      const matchedPolicyId =
        result.matchedDenyPolicies[0] ||
        result.matchedAllowPolicies[0] ||
        (result.rbacGranted ? 'RBAC-ALLOW' : 'RBAC-DENY');

      const auditRecord: AccessDecisionAuditRecord = {
        id: decisionId,
        decisionId,
        subjectEmail: truncateString(effectiveSubject.email, 160, 'operator@aegiscore.eu'),
        subjectRole: effectiveSubject.role,
        action,
        resourceType: resource.resourceType,
        securityZone: resource.securityZone,
        tenantId: truncateString(resource.tenantId, 64, 'ALL'),
        decision: result.decision,
        matchedPolicyId: truncateString(matchedPolicyId, 64, 'RBAC'),
        reason: truncateString(result.reason, 400, result.decision),
        evaluatedAtUtc: result.evaluatedAtUtc,
      };

      setLocalDecisionLogs((prev) => [auditRecord, ...prev.slice(0, 79)]);

      const shouldPersist = options?.persistAudit !== false;
      if (shouldPersist && user && user.emailVerified) {
        const path = `accessDecisionLogs/${decisionId}`;
        void setDoc(doc(db, 'accessDecisionLogs', decisionId), {
          ownerId: user.uid,
          decisionId: auditRecord.decisionId,
          subjectEmail: auditRecord.subjectEmail,
          subjectRole: auditRecord.subjectRole,
          action: auditRecord.action,
          resourceType: auditRecord.resourceType,
          securityZone: auditRecord.securityZone,
          tenantId: auditRecord.tenantId,
          decision: auditRecord.decision,
          matchedPolicyId: auditRecord.matchedPolicyId,
          reason: auditRecord.reason,
          createdAt: serverTimestamp(),
        }).catch((error) => {
          console.error('Failed to persist access decision audit log:', path, error);
        });
      }

      return result;
    },
    [activeSubject, environment, abacPolicies, user]
  );

  const verifyWithServerPdp = useCallback(
    async (params: {
      action: RbacPermission;
      resource: AbacResourceAttributes;
      environment: AbacEnvironmentAttributes;
      simulateSubject?: AbacSubjectAttributes;
    }): Promise<ServerPdpVerificationResult> => {
      if (!user) {
        return {
          ok: false,
          serverEnforced: false,
          error: 'Sign in with Google Cloud Sync first to verify against the authenticated Express server PDP.',
        };
      }
      try {
        const idToken = await user.getIdToken();
        const response = await fetch('/api/access-control/evaluate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({
            action: params.action,
            resource: params.resource,
            environment: params.environment,
            subject: params.simulateSubject,
          }),
        });
        const data = await response.json();
        if (!response.ok) {
          return {
            ok: false,
            serverEnforced: true,
            error: data?.error || `Server PDP returned HTTP ${response.status}`,
          };
        }
        return {
          ok: true,
          serverEnforced: true,
          verifiedEmail: user.email || undefined,
          authoritativeSubject: params.simulateSubject,
          result: data.result,
        };
      } catch (err) {
        return {
          ok: false,
          serverEnforced: false,
          error: err instanceof Error ? err.message : 'Unable to reach Express server PDP.',
        };
      }
    },
    [user]
  );

  const value = useMemo<AccessControlContextValue>(
    () => ({
      activeSubject,
      activeAssignmentId,
      environment,
      roleAssignments,
      persistedAssignmentIds,
      abacPolicies,
      persistedPolicyIds,
      decisionLogs,
      governanceAuditEvents,
      lastTransition,
      unreadGovernanceCount,
      clearUnreadGovernanceCount,
      isFirestoreSynced,
      switchActivePersona,
      updateSubjectAttributes,
      updateEnvironment,
      upsertRoleAssignment,
      deleteRoleAssignment,
      createAbacPolicy,
      toggleAbacPolicy,
      deleteAbacPolicy,
      recordGovernanceEvent,
      evaluateAndLogAccess,
      verifyWithServerPdp,
    }),
    [
      activeSubject,
      activeAssignmentId,
      environment,
      roleAssignments,
      persistedAssignmentIds,
      abacPolicies,
      persistedPolicyIds,
      decisionLogs,
      governanceAuditEvents,
      lastTransition,
      unreadGovernanceCount,
      clearUnreadGovernanceCount,
      isFirestoreSynced,
      switchActivePersona,
      updateSubjectAttributes,
      updateEnvironment,
      upsertRoleAssignment,
      deleteRoleAssignment,
      createAbacPolicy,
      toggleAbacPolicy,
      deleteAbacPolicy,
      recordGovernanceEvent,
      evaluateAndLogAccess,
      verifyWithServerPdp,
    ]
  );

  return <AccessControlContext.Provider value={value}>{children}</AccessControlContext.Provider>;
};

export function useAccessControl(): AccessControlContextValue {
  return useContext(AccessControlContext);
}
