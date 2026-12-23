import React, { useState, useMemo, useEffect } from 'react';
import {
  ShieldCheck,
  Users,
  SlidersHorizontal,
  Play,
  ClipboardList,
  Check,
  X,
  Plus,
  Trash2,
  Code2,
  Copy,
  Download,
  Cloud,
  LogIn,
  Server,
  Lock,
  Unlock,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  UserCheck,
  Edit3,
  Filter,
  KeyRound,
  ShieldAlert,
} from 'lucide-react';
import { useAccessControl, ServerPdpVerificationResult } from '../context/AccessControlContext';
import { useFirebase } from '../context/FirebaseContext';
import { RbacAuditTrailViewer } from './RbacAuditTrailViewer';
import { PamIamGovernancePanel } from './PamIamGovernancePanel';
import { EuSovereignDcAdvisorPanel } from './EuSovereignDcAdvisorPanel';
import {
  ALL_PERMISSIONS,
  RBAC_ROLES,
  TENANT_OPTIONS,
  AbacAttributeKey,
  AbacConditionOperator,
  AbacResourceAttributes,
  EnvGeoRegion,
  EnvVpnPosture,
  OperatorRoleAssignment,
  PolicySecurityZone,
  RbacPermission,
  RbacRoleId,
  ResourceCriticality,
  SecurityClearance,
  SubjectDepartment,
  evaluateAccessDecision,
  evaluatePolicyLiveStatus,
  exportAbacPoliciesAsRego,
  roleHasPermission,
} from '../lib/accessControl';

type GovernanceTab =
  | 'rbac_matrix'
  | 'abac_studio'
  | 'pam_iam'
  | 'pdp_simulator'
  | 'audit_log'
  | 'sovereign_dc';
type PrivilegeTierFilter = 'ALL' | 'TIER_1_SOC' | 'TIER_3_LEAD' | 'CISO' | 'AUDITOR' | 'NETOPS_OT';

const PRIVILEGE_TIER_OPTIONS: Array<{
  id: PrivilegeTierFilter;
  label: string;
  roles: RbacRoleId[];
}> = [
  { id: 'ALL', label: 'All Privilege Tiers', roles: [] },
  { id: 'TIER_1_SOC', label: 'Tier-1 SOC', roles: ['READ_ONLY_ANALYST'] },
  { id: 'TIER_3_LEAD', label: 'Tier-3 Lead', roles: ['SOC_LEAD'] },
  { id: 'CISO', label: 'CISO', roles: ['SUPER_ADMIN'] },
  { id: 'AUDITOR', label: 'Auditor', roles: ['COMPLIANCE_AUDITOR'] },
  { id: 'NETOPS_OT', label: 'NetOps & OT Ops', roles: ['NETOPS_ENGINEER', 'OT_ICS_OPERATOR'] },
];

function getPrivilegeTierLabel(role: RbacRoleId): string {
  switch (role) {
    case 'SUPER_ADMIN':
      return 'CISO · Tier 1';
    case 'SOC_LEAD':
      return 'Tier-3 Lead';
    case 'NETOPS_ENGINEER':
      return 'NetOps · Tier 3';
    case 'OT_ICS_OPERATOR':
      return 'OT / ICS · Tier 4';
    case 'COMPLIANCE_AUDITOR':
      return 'Auditor';
    case 'READ_ONLY_ANALYST':
      return 'Tier-1 SOC';
  }
}

const ROLE_ORDER: RbacRoleId[] = [
  'SUPER_ADMIN',
  'SOC_LEAD',
  'NETOPS_ENGINEER',
  'OT_ICS_OPERATOR',
  'COMPLIANCE_AUDITOR',
  'READ_ONLY_ANALYST',
];

const CLEARANCE_OPTIONS: SecurityClearance[] = [
  'PUBLIC',
  'CONFIDENTIAL',
  'SECRET',
  'TOP_SECRET_NATO',
];

const ZONE_OPTIONS: Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'> = [
  'IT_CAMPUS',
  'DMZ',
  'OT_SUBNETS',
];

const DEPARTMENT_OPTIONS: SubjectDepartment[] = ['SOC', 'NETOPS', 'OT_ENG', 'GRC_LEGAL', 'EXEC'];

const ATTRIBUTE_KEY_OPTIONS: Array<{ key: AbacAttributeKey; label: string; sample: string }> = [
  { key: 'subject.deviceTrustScore', label: 'Subject · TPM Device Trust Score (0–100)', sample: '85' },
  { key: 'subject.mfaVerified', label: 'Subject · FIDO2 / MFA Verified (true/false)', sample: 'false' },
  { key: 'subject.role', label: 'Subject · RBAC Role ID', sample: 'READ_ONLY_ANALYST' },
  { key: 'subject.department', label: 'Subject · Department', sample: 'SOC' },
  { key: 'subject.tenantId', label: 'Subject · Tenant Scope', sample: 'TENANT-EU-BANK-01' },
  { key: 'resource.securityZone', label: 'Resource · Security Zone', sample: 'OT_SUBNETS' },
  { key: 'resource.criticality', label: 'Resource · Criticality Tier', sample: 'TIER0_CRITICAL' },
  { key: 'resource.resourceType', label: 'Resource · Module Type', sample: 'firewall' },
  { key: 'env.geoRegion', label: 'Environment · Geo Region', sample: 'UNTRUSTED_GEO' },
  { key: 'env.vpnPosture', label: 'Environment · VPN Posture', sample: 'PUBLIC_UNTRUSTED' },
  { key: 'env.infoconLevel', label: 'Environment · INFOCON Level (1–5)', sample: '2' },
  { key: 'env.maintenanceWindowOpen', label: 'Environment · Maintenance Window Open', sample: 'false' },
  { key: 'env.utcHour', label: 'Environment · UTC Hour (0–23)', sample: '22' },
  { key: 'computed.tenantMismatch', label: 'Computed · Cross-Tenant Boundary Mismatch', sample: 'true' },
  { key: 'computed.clearanceInsufficient', label: 'Computed · Insufficient Security Clearance', sample: 'true' },
  { key: 'computed.zoneUnauthorized', label: 'Computed · Unauthorized Security Zone', sample: 'true' },
];

const OPERATOR_OPTIONS: Array<{ value: AbacConditionOperator; label: string }> = [
  { value: 'eq', label: 'equals (==)' },
  { value: 'neq', label: 'not equals (!=)' },
  { value: 'gte', label: 'greater or equal (>=)' },
  { value: 'lte', label: 'less or equal (<=)' },
  { value: 'in', label: 'in list (CSV)' },
  { value: 'not_in', label: 'not in list (CSV)' },
  { value: 'contains', label: 'contains' },
  { value: 'not_contains', label: 'does not contain' },
];

function getRoleBadgeStyle(role: RbacRoleId): string {
  switch (role) {
    case 'SUPER_ADMIN':
      return 'bg-purple-500/15 text-purple-200 border-purple-500/40';
    case 'SOC_LEAD':
      return 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40';
    case 'NETOPS_ENGINEER':
      return 'bg-sky-500/15 text-sky-200 border-sky-500/40';
    case 'OT_ICS_OPERATOR':
      return 'bg-amber-500/15 text-amber-200 border-amber-500/40';
    case 'COMPLIANCE_AUDITOR':
      return 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40';
    default:
      return 'bg-slate-700/40 text-slate-200 border-slate-600/60';
  }
}

function getClearanceBadgeStyle(clearance: SecurityClearance): string {
  switch (clearance) {
    case 'TOP_SECRET_NATO':
      return 'bg-rose-500/15 text-rose-200 border-rose-500/40';
    case 'SECRET':
      return 'bg-amber-500/15 text-amber-200 border-amber-500/40';
    case 'CONFIDENTIAL':
      return 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40';
    default:
      return 'bg-slate-700/40 text-slate-300 border-slate-600/60';
  }
}

export const RbacAbacGovernanceView: React.FC = () => {
  const { user, isAdmin, signInWithGoogle, isSigningIn } = useFirebase();
  const {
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
    evaluateAndLogAccess,
    verifyWithServerPdp,
  } = useAccessControl();

  const [activeTab, setActiveTab] = useState<GovernanceTab>('rbac_matrix');
  const [statusNotice, setStatusNotice] = useState<{
    tone: 'emerald' | 'amber' | 'rose';
    text: string;
  } | null>(null);
  const [flashMarker, setFlashMarker] = useState<{ kind: string; targetId: string } | null>(null);
  const [privilegeTierFilter, setPrivilegeTierFilter] = useState<PrivilegeTierFilter>('ALL');
  const [roleSwitchPulse, setRoleSwitchPulse] = useState(false);
  const [roleSwitchTick, setRoleSwitchTick] = useState(0);
  const [isolateEscalationsInAudit, setIsolateEscalationsInAudit] = useState(false);

  const prevActiveRoleRef = React.useRef<string>(`${activeAssignmentId}:${activeSubject.role}`);

  useEffect(() => {
    const sig = `${activeAssignmentId}:${activeSubject.role}`;
    if (prevActiveRoleRef.current === sig) return;
    prevActiveRoleRef.current = sig;
    setRoleSwitchTick((t) => t + 1);
    setRoleSwitchPulse(true);
    const timer = window.setTimeout(() => {
      setRoleSwitchPulse(false);
    }, 980);
    return () => window.clearTimeout(timer);
  }, [activeAssignmentId, activeSubject.role]);

  useEffect(() => {
    if (!lastTransition) return;
    setFlashMarker({ kind: lastTransition.kind, targetId: lastTransition.targetId });
    const timer = window.setTimeout(() => {
      setFlashMarker(null);
    }, 950);
    return () => window.clearTimeout(timer);
  }, [lastTransition]);

  // Assignment Form State
  const [showAssignmentForm, setShowAssignmentForm] = useState(false);
  const [editingAssignmentId, setEditingAssignmentId] = useState<string | undefined>(undefined);
  const [formEmail, setFormEmail] = useState('');
  const [formDisplayName, setFormDisplayName] = useState('');
  const [formRole, setFormRole] = useState<RbacRoleId>('NETOPS_ENGINEER');
  const [formTenantId, setFormTenantId] = useState<string>('TENANT-EU-BANK-01');
  const [formClearance, setFormClearance] = useState<SecurityClearance>('CONFIDENTIAL');
  const [formZones, setFormZones] = useState<Array<'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS'>>([
    'IT_CAMPUS',
    'DMZ',
  ]);
  const [formDept, setFormDept] = useState<SubjectDepartment>('NETOPS');
  const [formTrustScore, setFormTrustScore] = useState<number>(92);
  const [formMfaRequired, setFormMfaRequired] = useState<boolean>(true);
  const [formStatus, setFormStatus] = useState<'ACTIVE' | 'SUSPENDED'>('ACTIVE');
  const [isSavingAssignment, setIsSavingAssignment] = useState(false);

  // ABAC Policy Form State
  const [showPolicyForm, setShowPolicyForm] = useState(false);
  const [policyName, setPolicyName] = useState('');
  const [policyDesc, setPolicyDesc] = useState('');
  const [policyEffect, setPolicyEffect] = useState<'DENY' | 'ALLOW'>('DENY');
  const [policyPriority, setPolicyPriority] = useState<number>(12);
  const [policyTargetAction, setPolicyTargetAction] = useState<RbacPermission | '*'>(
    'firewall:mutate_rules'
  );
  const [policyAttr, setPolicyAttr] = useState<AbacAttributeKey>('env.utcHour');
  const [policyOp, setPolicyOp] = useState<AbacConditionOperator>('gte');
  const [policyVal, setPolicyVal] = useState<string>('22');
  const [policyComplianceRef, setPolicyComplianceRef] = useState<string>('NIST SP 800-162 · Custom');
  const [isSavingPolicy, setIsSavingPolicy] = useState(false);
  const [showRegoPreview, setShowRegoPreview] = useState(false);
  const [regoCopied, setRegoCopied] = useState(false);

  // Live PDP Simulator State
  const [simAction, setSimAction] = useState<RbacPermission>('firewall:ot_lockdown');
  const [simResourceType, setSimResourceType] =
    useState<AbacResourceAttributes['resourceType']>('firewall');
  const [simResourceTenant, setSimResourceTenant] = useState<string>('TENANT-OT-GRID-02');
  const [simResourceZone, setSimResourceZone] = useState<PolicySecurityZone>('OT_SUBNETS');
  const [simClassification, setSimClassification] = useState<SecurityClearance>('SECRET');
  const [simCriticality, setSimCriticality] = useState<ResourceCriticality>('TIER0_CRITICAL');
  const [isVerifyingServer, setIsVerifyingServer] = useState(false);
  const [serverVerifyResult, setServerVerifyResult] = useState<ServerPdpVerificationResult | null>(
    null
  );

  // Grouped Permissions for Matrix
  const permissionGroups = useMemo(() => {
    const map = new Map<string, typeof ALL_PERMISSIONS>();
    ALL_PERMISSIONS.forEach((p) => {
      const existing = map.get(p.group) ?? [];
      existing.push(p);
      map.set(p.group, existing);
    });
    return Array.from(map.entries());
  }, []);

  // Live Simulator Evaluation
  const simResource: AbacResourceAttributes = useMemo(
    () => ({
      resourceType: simResourceType,
      tenantId: simResourceTenant,
      securityZone: simResourceZone,
      classification: simClassification,
      criticality: simCriticality,
    }),
    [simResourceType, simResourceTenant, simResourceZone, simClassification, simCriticality]
  );

  const liveSimDecision = useMemo(
    () =>
      evaluateAccessDecision({
        subject: activeSubject,
        action: simAction,
        resource: simResource,
        environment,
        policies: abacPolicies,
      }),
    [activeSubject, simAction, simResource, environment, abacPolicies]
  );

  const regoBundle = useMemo(() => exportAbacPoliciesAsRego(abacPolicies), [abacPolicies]);

  // Decision Telemetry
  const allowCount = useMemo(
    () => decisionLogs.filter((d) => d.decision === 'ALLOW').length,
    [decisionLogs]
  );
  const denyCount = useMemo(
    () => decisionLogs.filter((d) => d.decision === 'DENY').length,
    [decisionLogs]
  );
  const enabledPoliciesCount = useMemo(
    () => abacPolicies.filter((p) => p.enabled).length,
    [abacPolicies]
  );
  const escalationEventCount = useMemo(
    () => governanceAuditEvents.filter((ev) => ev.eventType === 'PRIVILEGE_ESCALATION').length,
    [governanceAuditEvents]
  );

  const filteredRoleAssignments = useMemo(() => {
    if (privilegeTierFilter === 'ALL') return roleAssignments;
    const option = PRIVILEGE_TIER_OPTIONS.find((o) => o.id === privilegeTierFilter);
    if (!option || option.roles.length === 0) return roleAssignments;
    return roleAssignments.filter((asg) => option.roles.includes(asg.role));
  }, [roleAssignments, privilegeTierFilter]);

  const openCreateAssignment = () => {
    setEditingAssignmentId(undefined);
    setFormEmail('');
    setFormDisplayName('');
    setFormRole('NETOPS_ENGINEER');
    setFormTenantId('TENANT-EU-BANK-01');
    setFormClearance('CONFIDENTIAL');
    setFormZones(['IT_CAMPUS', 'DMZ']);
    setFormDept('NETOPS');
    setFormTrustScore(92);
    setFormMfaRequired(true);
    setFormStatus('ACTIVE');
    setShowAssignmentForm(true);
  };

  const openEditAssignment = (item: OperatorRoleAssignment) => {
    setEditingAssignmentId(item.assignmentId);
    setFormEmail(item.subjectEmail);
    setFormDisplayName(item.displayName);
    setFormRole(item.role);
    setFormTenantId(item.tenantId);
    setFormClearance(item.clearanceLevel);
    setFormZones([...item.securityZones]);
    setFormDept(item.department);
    setFormTrustScore(item.deviceTrustScore);
    setFormMfaRequired(item.mfaRequired);
    setFormStatus(item.status);
    setShowAssignmentForm(true);
  };

  const toggleFormZone = (zone: 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS') => {
    setFormZones((prev) => {
      if (prev.includes(zone)) {
        return prev.length > 1 ? prev.filter((z) => z !== zone) : prev;
      }
      return [...prev, zone];
    });
  };

  const handleSaveAssignment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formEmail.trim() || !formDisplayName.trim()) {
      setStatusNotice({ tone: 'amber', text: 'Enter both an operator email and display name.' });
      return;
    }
    setIsSavingAssignment(true);
    setStatusNotice(null);
    try {
      const res = await upsertRoleAssignment({
        assignmentId: editingAssignmentId,
        subjectEmail: formEmail.trim(),
        displayName: formDisplayName.trim(),
        role: formRole,
        tenantId: formTenantId,
        clearanceLevel: formClearance,
        securityZones: formZones,
        department: formDept,
        deviceTrustScore: formTrustScore,
        mfaRequired: formMfaRequired,
        status: formStatus,
      });
      setShowAssignmentForm(false);
      setStatusNotice({
        tone: 'emerald',
        text: res.persisted
          ? `Role assignment ${res.id} saved and synced to Firestore.`
          : `Role assignment ${res.id} saved to active session (sign in with Cloud Sync to persist).`,
      });
    } catch (err) {
      setStatusNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to save role assignment.',
      });
    } finally {
      setIsSavingAssignment(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyName.trim() || !policyVal.trim()) {
      setStatusNotice({ tone: 'amber', text: 'Provide a policy name and condition value.' });
      return;
    }
    setIsSavingPolicy(true);
    setStatusNotice(null);
    try {
      const res = await createAbacPolicy({
        name: policyName.trim(),
        description:
          policyDesc.trim() ||
          `Enforce ${policyEffect} when ${policyAttr} ${policyOp} ${policyVal.trim()}.`,
        effect: policyEffect,
        priority: policyPriority,
        targetAction: policyTargetAction,
        conditionAttribute: policyAttr,
        conditionOperator: policyOp,
        conditionValue: policyVal.trim(),
        complianceRef: policyComplianceRef.trim() || 'NIST SP 800-162',
      });
      setShowPolicyForm(false);
      setPolicyName('');
      setPolicyDesc('');
      setStatusNotice({
        tone: 'emerald',
        text: res.persisted
          ? `ABAC policy ${res.id} created and persisted to Firestore.`
          : `ABAC policy ${res.id} activated in live session PDP.`,
      });
    } catch (err) {
      setStatusNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to save ABAC policy.',
      });
    } finally {
      setIsSavingPolicy(false);
    }
  };

  const handleCopyRego = async () => {
    try {
      await navigator.clipboard.writeText(regoBundle);
      setRegoCopied(true);
      setTimeout(() => setRegoCopied(false), 1800);
    } catch {
      setStatusNotice({ tone: 'amber', text: 'Clipboard unavailable in this browser context.' });
    }
  };

  const handleDownloadRego = () => {
    const blob = new Blob([regoBundle], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-rbac-abac-policy-${new Date().toISOString().slice(0, 10)}.rego`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleLogSimDecision = () => {
    const res = evaluateAndLogAccess(simAction, simResource, { persistAudit: true });
    setStatusNotice({
      tone: res.decision === 'ALLOW' ? 'emerald' : 'amber',
      text: `PDP decision logged (${res.decision}): ${res.reason}`,
    });
  };

  const handleServerPdpVerify = async () => {
    setIsVerifyingServer(true);
    setServerVerifyResult(null);
    const res = await verifyWithServerPdp({
      action: simAction,
      resource: simResource,
      environment,
      simulateSubject: activeSubject,
    });
    setServerVerifyResult(res);
    setIsVerifyingServer(false);
  };

  const handleToggleAssignmentStatus = async (asg: OperatorRoleAssignment) => {
    const nextStatus = asg.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
    try {
      await upsertRoleAssignment({
        assignmentId: asg.assignmentId,
        subjectEmail: asg.subjectEmail,
        displayName: asg.displayName,
        role: asg.role,
        tenantId: asg.tenantId,
        clearanceLevel: asg.clearanceLevel,
        securityZones: asg.securityZones,
        department: asg.department,
        deviceTrustScore: asg.deviceTrustScore,
        mfaRequired: asg.mfaRequired,
        status: nextStatus,
      });
      setStatusNotice({
        tone: nextStatus === 'ACTIVE' ? 'emerald' : 'amber',
        text: `Role assignment ${asg.assignmentId} (${asg.displayName}) transitioned to ${nextStatus} and logged to audit trail.`,
      });
    } catch (err) {
      setStatusNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to toggle assignment status.',
      });
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono uppercase tracking-wider text-cyan-400">
              <ShieldCheck className="w-4 h-4" />
              <span>NIST SP 800-162 · XACML 3.0 Explicit Deny-Overrides · NIST SP 800-207</span>
            </div>
            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight">
              Hybrid RBAC &amp; ABAC Access Control Governance
            </h1>
            <p className="text-xs sm:text-sm text-slate-400 max-w-3xl">
              Enforce least-privilege Role-Based Access Control combined with dynamic Attribute-Based
              Policy Decision Point (PDP) guardrails across security zones, tenants, clearances, TPM
              posture, and maintenance windows.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {isFirestoreSynced ? (
              <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/35 text-xs font-mono text-emerald-300">
                <Cloud className="w-3.5 h-3.5" />
                <span>Firestore Live Sync</span>
              </div>
            ) : (
              <button
                type="button"
                disabled={isSigningIn}
                onClick={() => void signInWithGoogle()}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs font-mono text-cyan-200 transition-colors cursor-pointer disabled:opacity-50"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Sign In to Persist Policies</span>
              </button>
            )}
          </div>
        </div>

        {/* Executive KPI Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 mt-5">
          <div
            key={`active-role-kpi-${roleSwitchTick}`}
            className={`bg-slate-950/70 border rounded-xl p-3.5 rbac-role-kpi-card ${
              roleSwitchPulse
                ? 'border-cyan-400/75 rbac-role-kpi-transition'
                : 'border-slate-800/90'
            }`}
          >
            <div className="flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
              <span>Active Operator Role</span>
              <span className="inline-flex items-center gap-1.5 text-[10px] text-cyan-300">
                <span className="rbac-status-pulse rbac-status-pulse-cyan" />
                {roleSwitchPulse ? 'SWITCHED' : 'LIVE'}
              </span>
            </div>
            <div
              key={`role-swap-${activeSubject.role}-${roleSwitchTick}`}
              className="mt-1.5 flex items-center justify-between gap-2 rbac-role-badge-swap"
            >
              <span className="text-sm font-bold text-slate-100 truncate">
                {RBAC_ROLES[activeSubject.role].shortLabel}
              </span>
              <span
                className={`px-2 py-0.5 text-[10px] font-mono rounded border ${getClearanceBadgeStyle(
                  activeSubject.clearanceLevel
                )}`}
              >
                {activeSubject.clearanceLevel}
              </span>
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400 truncate">
              Tenant: {activeSubject.tenantId} · Zones: {activeSubject.securityZones.join(', ')}
            </div>
          </div>

          <div className="bg-slate-950/70 border border-slate-800/90 rounded-xl p-3.5">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Active ABAC Guardrails
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-cyan-300 tabular-nums">
                {enabledPoliciesCount}/{abacPolicies.length}
              </span>
              <span className="text-[11px] font-mono text-slate-400">rules enforced</span>
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400">
              Explicit DENY overrides RBAC grants
            </div>
          </div>

          <div className="bg-slate-950/70 border border-slate-800/90 rounded-xl p-3.5">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              PDP Decision Telemetry
            </div>
            <div className="mt-1.5 flex items-center gap-3 font-mono text-sm tabular-nums">
              <span className="text-emerald-400 font-bold">{allowCount} ALLOW</span>
              <span className="text-slate-600">/</span>
              <span className="text-rose-400 font-bold">{denyCount} DENY</span>
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400">
              {decisionLogs.length} immutable audit records
            </div>
          </div>

          <div className="bg-slate-950/70 border border-slate-800/90 rounded-xl p-3.5">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Live Zero-Trust Posture
            </div>
            <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-sm">
              <span
                className={`font-bold tabular-nums ${
                  activeSubject.deviceTrustScore >= 80 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                TPM {activeSubject.deviceTrustScore}/100
              </span>
              <span
                className={`text-[11px] px-2 py-0.5 rounded border ${
                  activeSubject.mfaVerified
                    ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/35'
                    : 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                }`}
              >
                MFA {activeSubject.mfaVerified ? 'VERIFIED' : 'ABSENT'}
              </span>
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400 truncate">
              {environment.geoRegion} · {environment.vpnPosture}
            </div>
          </div>
        </div>
      </div>

      {/* Live Persona & Context Switcher Strip */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <UserCheck className="w-4 h-4 text-cyan-400" />
            <h2 className="text-xs font-mono font-semibold uppercase tracking-wider text-slate-200">
              Live Session Persona &amp; ABAC Context Controller
            </h2>
          </div>
          <span className="text-[11px] text-slate-400">
            Changes apply immediately across the Firewall Fleet and PDP Simulator
          </span>
        </div>

        {/* Persona Selector Buttons */}
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-2">
          {roleAssignments.slice(0, 6).map((asg) => {
            const isSelected = activeAssignmentId === asg.assignmentId;
            const isActiveAssignment = asg.status === 'ACTIVE';
            return (
              <button
                key={asg.assignmentId}
                type="button"
                onClick={() => switchActivePersona(asg.assignmentId)}
                className={`p-2.5 rounded-xl border text-left rbac-persona-card cursor-pointer ${
                  isSelected
                    ? `bg-cyan-500/12 border-cyan-500/60 ${
                        roleSwitchPulse ? 'rbac-role-switch-pulse' : 'rbac-persona-card-active'
                      }`
                    : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span
                      className={
                        isSelected
                          ? 'rbac-status-pulse rbac-status-pulse-cyan'
                          : isActiveAssignment
                          ? 'rbac-status-pulse rbac-status-pulse-emerald'
                          : 'rbac-status-dot-muted'
                      }
                    />
                    <span className="text-[11px] font-semibold text-slate-100 truncate">
                      {RBAC_ROLES[asg.role].shortLabel}
                    </span>
                  </div>
                  {isSelected && <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />}
                </div>
                <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
                  {asg.displayName}
                </div>
                <div className="mt-1.5 flex items-center justify-between gap-1 text-[10px] font-mono">
                  <span className="text-slate-500 truncate">{asg.clearanceLevel.replace('_NATO', '')}</span>
                  <span className={isSelected ? 'text-cyan-300 font-semibold shrink-0' : 'text-cyan-400/80 shrink-0'}>
                    {isSelected ? 'LIVE' : `${asg.securityZones.length}z`}
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Live Subject & Environment Attribute Controls */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 pt-2 border-t border-slate-800/80">
          {/* TPM Device Trust Score */}
          <div className="space-y-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">TPM Trust</span>
              <span
                className={`font-bold tabular-nums ${
                  activeSubject.deviceTrustScore >= 80 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {activeSubject.deviceTrustScore}/100
              </span>
            </div>
            <input
              type="range"
              min={30}
              max={100}
              value={activeSubject.deviceTrustScore}
              onChange={(e) =>
                updateSubjectAttributes({ deviceTrustScore: Number(e.target.value) })
              }
              aria-label="TPM Device Trust Score"
              className="w-full accent-cyan-400 cursor-pointer"
            />
          </div>

          {/* MFA Verified Toggle */}
          <div className="space-y-1">
            <span className="block text-[11px] font-mono text-slate-400">FIDO2 MFA Posture</span>
            <button
              type="button"
              onClick={() => updateSubjectAttributes({ mfaVerified: !activeSubject.mfaVerified })}
              className={`w-full px-2.5 py-1.5 rounded-lg border text-xs font-mono font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                activeSubject.mfaVerified
                  ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                  : 'bg-rose-500/15 border-rose-500/50 text-rose-200'
              }`}
            >
              {activeSubject.mfaVerified ? (
                <>
                  <Lock className="w-3.5 h-3.5" /> Verified
                </>
              ) : (
                <>
                  <Unlock className="w-3.5 h-3.5" /> Unverified
                </>
              )}
            </button>
          </div>

          {/* Geo Region */}
          <div className="space-y-1">
            <label className="block text-[11px] font-mono text-slate-400">Geo Region</label>
            <select
              value={environment.geoRegion}
              onChange={(e) => updateEnvironment({ geoRegion: e.target.value as EnvGeoRegion })}
              className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="EU_SOVEREIGN">EU_SOVEREIGN</option>
              <option value="US_ALLY">US_ALLY</option>
              <option value="UNTRUSTED_GEO">UNTRUSTED_GEO</option>
            </select>
          </div>

          {/* VPN Posture */}
          <div className="space-y-1">
            <label className="block text-[11px] font-mono text-slate-400">Tunnel Posture</label>
            <select
              value={environment.vpnPosture}
              onChange={(e) => updateEnvironment({ vpnPosture: e.target.value as EnvVpnPosture })}
              className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="PQC_WIREGUARD">PQC_WIREGUARD</option>
              <option value="CORP_MTLS">CORP_MTLS</option>
              <option value="PUBLIC_UNTRUSTED">PUBLIC_UNTRUSTED</option>
            </select>
          </div>

          {/* Maintenance Window */}
          <div className="space-y-1">
            <span className="block text-[11px] font-mono text-slate-400">OT Maint Window</span>
            <button
              type="button"
              onClick={() =>
                updateEnvironment({ maintenanceWindowOpen: !environment.maintenanceWindowOpen })
              }
              className={`w-full px-2.5 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer ${
                environment.maintenanceWindowOpen
                  ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                  : 'bg-amber-500/15 border-amber-500/45 text-amber-200'
              }`}
            >
              {environment.maintenanceWindowOpen ? 'WINDOW OPEN' : 'CHANGE FREEZE'}
            </button>
          </div>

          {/* INFOCON Level */}
          <div className="space-y-1">
            <label className="block text-[11px] font-mono text-slate-400">INFOCON Level</label>
            <select
              value={environment.infoconLevel}
              onChange={(e) =>
                updateEnvironment({
                  infoconLevel: Number(e.target.value) as 1 | 2 | 3 | 4 | 5,
                })
              }
              className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value={1}>INFOCON 1 (Crisis)</option>
              <option value={2}>INFOCON 2 (High)</option>
              <option value={3}>INFOCON 3 (Elevated)</option>
              <option value={4}>INFOCON 4 (Guarded)</option>
              <option value={5}>INFOCON 5 (Nominal)</option>
            </select>
          </div>
        </div>
      </div>

      {/* Inline Status Notice */}
      {statusNotice && (
        <div
          className={`px-4 py-3 rounded-xl border text-xs font-mono flex items-center justify-between gap-3 ${
            statusNotice.tone === 'emerald'
              ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
              : statusNotice.tone === 'amber'
              ? 'bg-amber-500/10 border-amber-500/40 text-amber-200'
              : 'bg-rose-500/10 border-rose-500/40 text-rose-200'
          }`}
        >
          <span>{statusNotice.text}</span>
          <button
            type="button"
            onClick={() => setStatusNotice(null)}
            className="text-slate-400 hover:text-slate-100 cursor-pointer"
            aria-label="Dismiss notice"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Sub-Navigation Tabs + Quick Escalation Isolation Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              {
                id: 'rbac_matrix',
                label: 'RBAC Role Matrix & Assignments',
                icon: Users,
                count: roleAssignments.length,
              },
              {
                id: 'abac_studio',
                label: 'ABAC Policy Studio & Rego',
                icon: SlidersHorizontal,
                count: abacPolicies.length,
              },
              {
                id: 'pam_iam',
                label: 'PAM, IAM & PKCS#11 HSM-7',
                icon: KeyRound,
              },
              {
                id: 'pdp_simulator',
                label: 'Live PDP Simulator & Server Verify',
                icon: Play,
              },
              {
                id: 'audit_log',
                label: 'Real-Time Audit Trail',
                icon: ClipboardList,
                count: governanceAuditEvents.length + decisionLogs.length,
                liveUnread: activeTab !== 'audit_log' ? unreadGovernanceCount : 0,
              },
              {
                id: 'sovereign_dc',
                label: 'EU Sovereign DC & On-Prem',
                icon: Server,
                count: 9,
              },
            ] as Array<{
              id: GovernanceTab;
              label: string;
              icon: React.ComponentType<{ className?: string }>;
              count?: number;
              liveUnread?: number;
            }>
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setActiveTab(tab.id);
                  if (tab.id === 'audit_log') clearUnreadGovernanceCount();
                }}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                    : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{tab.label}</span>
                {tab.liveUnread !== undefined && tab.liveUnread > 0 ? (
                  <span className="inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/45 text-[10px] font-mono font-bold text-rose-200 tabular-nums">
                    <span className="rbac-status-pulse rbac-status-pulse-rose" />
                    +{tab.liveUnread}
                  </span>
                ) : (
                  tab.count !== undefined && (
                    <span className="px-1.5 py-0.5 rounded bg-slate-950/80 text-[10px] font-mono text-slate-400 tabular-nums">
                      {tab.count}
                    </span>
                  )
                )}
              </button>
            );
          })}
        </div>

        {/* Quick-Filter Toggle to Isolate Privilege Escalation Audit Events */}
        <button
          type="button"
          role="switch"
          aria-checked={activeTab === 'audit_log' && isolateEscalationsInAudit}
          onClick={() => {
            const nextOn = !(activeTab === 'audit_log' && isolateEscalationsInAudit);
            setIsolateEscalationsInAudit(nextOn);
            setActiveTab('audit_log');
            clearUnreadGovernanceCount();
          }}
          className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-all cursor-pointer ${
            activeTab === 'audit_log' && isolateEscalationsInAudit
              ? 'bg-rose-500/18 border-rose-500/65 text-rose-100 escalation-toggle-active'
              : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-rose-500/45 hover:text-rose-200'
          }`}
          title="Quick-filter audit trail to isolate privilege escalation events"
        >
          <span
            className={`relative inline-flex h-3.5 w-6 items-center rounded-full transition-colors ${
              activeTab === 'audit_log' && isolateEscalationsInAudit
                ? 'bg-rose-500'
                : 'bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-2.5 w-2.5 transform rounded-full bg-white transition-transform ${
                activeTab === 'audit_log' && isolateEscalationsInAudit
                  ? 'translate-x-3'
                  : 'translate-x-0.5'
              }`}
            />
          </span>
          <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
          <span>Escalations Only</span>
          <span className="px-1.5 py-0.5 rounded bg-slate-950/90 text-[10px] font-bold text-rose-300 tabular-nums">
            {escalationEventCount}
          </span>
        </button>
      </div>

      {/* ===================================================================== */}
      {/* TAB 1: RBAC ROLE MATRIX & OPERATOR ASSIGNMENTS                        */}
      {/* ===================================================================== */}
      {activeTab === 'rbac_matrix' && (
        <div className="space-y-6">
          {/* Operator Role Assignments Section */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-100">
                  Operator RBAC Role &amp; ABAC Attribute Assignments
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Bind verified identities to RBAC roles, security clearances, multi-tenant VNI
                  scopes, and authorized firewall zones.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700/90">
                  <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <label
                    htmlFor="rbac-privilege-tier-filter"
                    className="text-[11px] font-mono text-slate-400 whitespace-nowrap"
                  >
                    Privilege Tier:
                  </label>
                  <select
                    id="rbac-privilege-tier-filter"
                    value={privilegeTierFilter}
                    onChange={(e) => setPrivilegeTierFilter(e.target.value as PrivilegeTierFilter)}
                    aria-label="Filter role assignments by privilege tier"
                    className="bg-transparent text-xs font-mono font-semibold text-slate-100 focus:outline-none cursor-pointer pr-1"
                  >
                    {PRIVILEGE_TIER_OPTIONS.map((opt) => {
                      const count =
                        opt.id === 'ALL'
                          ? roleAssignments.length
                          : roleAssignments.filter((r) => opt.roles.includes(r.role)).length;
                      return (
                        <option
                          key={opt.id}
                          value={opt.id}
                          className="bg-slate-950 text-slate-100"
                        >
                          {opt.label} ({count})
                        </option>
                      );
                    })}
                  </select>
                  {privilegeTierFilter !== 'ALL' && (
                    <button
                      type="button"
                      onClick={() => setPrivilegeTierFilter('ALL')}
                      className="text-slate-400 hover:text-cyan-300 transition-colors cursor-pointer"
                      title="Clear privilege tier filter"
                      aria-label="Clear privilege tier filter"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <span className="text-[11px] font-mono text-slate-400 tabular-nums hidden sm:inline">
                  {filteredRoleAssignments.length}/{roleAssignments.length} shown
                </span>

                <button
                  type="button"
                  onClick={openCreateAssignment}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Assign Operator Role</span>
                </button>
              </div>
            </div>

            {showAssignmentForm && (
              <form
                onSubmit={handleSaveAssignment}
                className="p-5 bg-slate-950/75 border-b border-slate-800 space-y-4"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-semibold uppercase tracking-wider text-cyan-300">
                    {editingAssignmentId
                      ? `Edit Assignment ${editingAssignmentId}`
                      : 'New Operator RBAC / ABAC Assignment'}
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowAssignmentForm(false)}
                    className="text-slate-400 hover:text-slate-100 cursor-pointer"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                {!isAdmin && (
                  <div className="px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-500/35 text-[11px] font-mono text-amber-200 flex items-center gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      Anti-privilege-escalation active: non-admin accounts cannot assign
                      SUPER_ADMIN or TOP_SECRET_NATO clearance in Firestore.
                    </span>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Operator Email
                    </label>
                    <input
                      type="email"
                      required
                      value={formEmail}
                      onChange={(e) => setFormEmail(e.target.value)}
                      placeholder="analyst@aegiscore.eu"
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Display Name
                    </label>
                    <input
                      type="text"
                      required
                      value={formDisplayName}
                      onChange={(e) => setFormDisplayName(e.target.value)}
                      placeholder="Elena Rostova (NetOps)"
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      RBAC Role
                    </label>
                    <select
                      value={formRole}
                      onChange={(e) => setFormRole(e.target.value as RbacRoleId)}
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {ROLE_ORDER.map((r) => (
                        <option key={r} value={r} disabled={!isAdmin && r === 'SUPER_ADMIN'}>
                          {RBAC_ROLES[r].label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Tenant Scope
                    </label>
                    <select
                      value={formTenantId}
                      onChange={(e) => setFormTenantId(e.target.value)}
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {TENANT_OPTIONS.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Security Clearance
                    </label>
                    <select
                      value={formClearance}
                      onChange={(e) => setFormClearance(e.target.value as SecurityClearance)}
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {CLEARANCE_OPTIONS.map((c) => (
                        <option key={c} value={c} disabled={!isAdmin && c === 'TOP_SECRET_NATO'}>
                          {c}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Department &amp; Trust ({formTrustScore}/100)
                    </label>
                    <div className="flex items-center gap-2">
                      <select
                        value={formDept}
                        onChange={(e) => setFormDept(e.target.value as SubjectDepartment)}
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                      >
                        {DEPARTMENT_OPTIONS.map((d) => (
                          <option key={d} value={d}>
                            {d}
                          </option>
                        ))}
                      </select>
                      <input
                        type="number"
                        min={0}
                        max={100}
                        value={formTrustScore}
                        onChange={(e) => setFormTrustScore(Number(e.target.value))}
                        className="w-20 px-2 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
                  <div className="flex flex-wrap items-center gap-3">
                    <span className="text-[11px] font-mono text-slate-400">Authorized Zones:</span>
                    {ZONE_OPTIONS.map((z) => {
                      const active = formZones.includes(z);
                      return (
                        <button
                          key={z}
                          type="button"
                          onClick={() => toggleFormZone(z)}
                          className={`px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors cursor-pointer ${
                            active
                              ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                              : 'bg-slate-900 border-slate-700 text-slate-400'
                          }`}
                        >
                          {z}
                        </button>
                      );
                    })}
                    <label className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300 ml-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={formMfaRequired}
                        onChange={(e) => setFormMfaRequired(e.target.checked)}
                        className="accent-cyan-400"
                      />
                      <span>MFA Verified</span>
                    </label>
                    <select
                      value={formStatus}
                      onChange={(e) => setFormStatus(e.target.value as 'ACTIVE' | 'SUSPENDED')}
                      className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[11px] font-mono text-slate-200"
                    >
                      <option value="ACTIVE">ACTIVE</option>
                      <option value="SUSPENDED">SUSPENDED</option>
                    </select>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowAssignmentForm(false)}
                      className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium hover:bg-slate-700 cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={isSavingAssignment}
                      className="px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                    >
                      {isSavingAssignment ? 'Saving...' : 'Save Assignment'}
                    </button>
                  </div>
                </div>
              </form>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/70 text-[11px] font-mono uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Operator</th>
                    <th className="px-4 py-3">RBAC Role</th>
                    <th className="px-4 py-3">Clearance</th>
                    <th className="px-4 py-3">Tenant Scope</th>
                    <th className="px-4 py-3">Authorized Zones</th>
                    <th className="px-4 py-3">TPM / MFA</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredRoleAssignments.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-8 text-center">
                        <div className="text-xs font-mono text-slate-400">
                          No operator role assignments match the selected privilege tier.
                        </div>
                        <button
                          type="button"
                          onClick={() => setPrivilegeTierFilter('ALL')}
                          className="mt-2 inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-mono text-cyan-300 cursor-pointer"
                        >
                          Show All Privilege Tiers
                        </button>
                      </td>
                    </tr>
                  ) : (
                    filteredRoleAssignments.map((asg) => {
                      const isCurrent = activeAssignmentId === asg.assignmentId;
                      const isPersisted = persistedAssignmentIds.has(asg.assignmentId);
                      const isActiveStatus = asg.status === 'ACTIVE';
                      const isFlashing =
                        flashMarker &&
                        (flashMarker.kind === 'ROLE' || flashMarker.kind === 'PERSONA') &&
                        flashMarker.targetId === asg.assignmentId;
                      return (
                        <tr
                          key={asg.assignmentId}
                          className={`rbac-assignment-row ${
                            isCurrent
                              ? 'bg-cyan-500/7 rbac-assignment-row-current'
                              : !isActiveStatus
                              ? 'opacity-60 hover:opacity-90'
                              : 'hover:bg-slate-800/30'
                          } ${isFlashing ? 'rbac-assignment-row-flash' : ''}`}
                        >
                          <td className="px-4 py-3 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => void handleToggleAssignmentStatus(asg)}
                              title="Toggle ACTIVE / SUSPENDED status"
                              className={`inline-flex items-center gap-2 px-2 py-0.5 rounded-md border text-[10px] font-mono font-bold transition-colors cursor-pointer ${
                                isCurrent && isActiveStatus
                                  ? 'bg-cyan-500/15 border-cyan-500/45 text-cyan-200'
                                  : isActiveStatus
                                  ? 'bg-emerald-500/12 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/20'
                                  : 'bg-slate-800/80 border-slate-700 text-slate-400 hover:text-slate-200'
                              }`}
                            >
                              <span
                                className={
                                  isCurrent && isActiveStatus
                                    ? 'rbac-status-pulse rbac-status-pulse-cyan'
                                    : isActiveStatus
                                    ? 'rbac-status-pulse rbac-status-pulse-emerald'
                                    : 'rbac-status-dot-muted'
                                }
                              />
                              <span>
                                {isCurrent && isActiveStatus
                                  ? 'ASSUMED'
                                  : isActiveStatus
                                  ? 'ACTIVE'
                                  : 'SUSPENDED'}
                              </span>
                            </button>
                          </td>
                          <td className="px-4 py-3">
                            <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                              <span>{asg.displayName}</span>
                              {isPersisted && (
                                <span title="Synced in Firestore" className="inline-flex">
                                  <Cloud className="w-3 h-3 text-emerald-400 shrink-0" />
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] font-mono text-slate-400">
                              {asg.subjectEmail}
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <span
                              className={`inline-block px-2 py-0.5 rounded border text-[11px] font-mono font-semibold transition-colors ${getRoleBadgeStyle(
                                asg.role
                              )}`}
                            >
                              {asg.role}
                            </span>
                            <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                              {getPrivilegeTierLabel(asg.role)}
                            </div>
                          </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[10px] font-mono transition-colors ${getClearanceBadgeStyle(
                              asg.clearanceLevel
                            )}`}
                          >
                            {asg.clearanceLevel}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-300">
                          {asg.tenantId}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap gap-1">
                            {asg.securityZones.map((z) => (
                              <span
                                key={z}
                                className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] font-mono text-slate-300"
                              >
                                {z}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] tabular-nums">
                          <span
                            className={
                              asg.deviceTrustScore >= 80 ? 'text-emerald-400' : 'text-rose-400'
                            }
                          >
                            {asg.deviceTrustScore}/100
                          </span>
                          <span className="text-slate-600 mx-1">·</span>
                          <span className={asg.mfaRequired ? 'text-cyan-300' : 'text-rose-400'}>
                            {asg.mfaRequired ? 'MFA' : 'NO-MFA'}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => switchActivePersona(asg.assignmentId)}
                              className={`px-2 py-1 rounded text-[11px] font-mono border transition-colors cursor-pointer ${
                                isCurrent
                                  ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                                  : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
                              }`}
                            >
                              {isCurrent ? 'Active' : 'Assume'}
                            </button>
                            <button
                              type="button"
                              onClick={() => openEditAssignment(asg)}
                              className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
                              title="Edit role assignment"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                            {asg.assignmentId !== 'ASG-001' && (
                              <button
                                type="button"
                                onClick={() => void deleteRoleAssignment(asg.assignmentId)}
                                className="p-1.5 rounded bg-slate-800 hover:bg-rose-900/60 text-slate-400 hover:text-rose-300 cursor-pointer"
                                title="Delete assignment"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  }))}
                </tbody>
              </table>
            </div>
          </div>

          {/* 6-Role × 18-Permission RBAC Matrix */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800">
              <h3 className="text-sm font-bold text-slate-100">
                Enterprise RBAC Permission Matrix (6 Roles × 18 Granular Capabilities)
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Baseline RBAC grants are evaluated first; ABAC policies can dynamically override
                any grant with Explicit DENY based on runtime posture and context.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/80 text-[11px] font-mono uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-3 min-w-[240px]">Permission Capability</th>
                    {ROLE_ORDER.map((r) => {
                      const isActiveRole = activeSubject.role === r;
                      return (
                        <th
                          key={r}
                          className={`px-3 py-3 text-center whitespace-nowrap rbac-matrix-col-active ${
                            isActiveRole
                              ? `text-cyan-300 bg-cyan-500/10 ${
                                  roleSwitchPulse ? 'rbac-matrix-col-pulse' : ''
                                }`
                              : ''
                          }`}
                        >
                          <span className="inline-flex items-center justify-center gap-1.5">
                            {isActiveRole && (
                              <span className="rbac-status-pulse rbac-status-pulse-cyan" />
                            )}
                            <span>{RBAC_ROLES[r].shortLabel}</span>
                          </span>
                        </th>
                      );
                    })}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {permissionGroups.map(([groupName, perms]) => (
                    <React.Fragment key={groupName}>
                      <tr className="bg-slate-950/50">
                        <td
                          colSpan={ROLE_ORDER.length + 1}
                          className="px-4 py-1.5 text-[10px] font-mono uppercase tracking-wider text-cyan-400/90 font-semibold"
                        >
                          {groupName}
                        </td>
                      </tr>
                      {perms.map((perm) => (
                        <tr key={perm.id} className="hover:bg-slate-800/30">
                          <td className="px-4 py-2.5">
                            <div className="flex items-center gap-2">
                              <span className="font-medium text-slate-200">{perm.label}</span>
                              {perm.mutating && (
                                <span className="px-1.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-[9px] font-mono text-amber-300 uppercase">
                                  Mutating
                                </span>
                              )}
                            </div>
                            <div className="text-[10px] font-mono text-slate-500">{perm.id}</div>
                          </td>
                          {ROLE_ORDER.map((roleId) => {
                            const allowed = roleHasPermission(roleId, perm.id);
                            const isActiveRole = activeSubject.role === roleId;
                            return (
                              <td
                                key={roleId}
                                className={`px-3 py-2.5 text-center rbac-matrix-col-active ${
                                  isActiveRole
                                    ? `bg-cyan-500/5 ${
                                        roleSwitchPulse ? 'rbac-matrix-col-pulse' : ''
                                      }`
                                    : ''
                                }`}
                              >
                                {allowed ? (
                                  <span
                                    className={`inline-flex items-center justify-center w-6 h-6 rounded-full border transition-transform ${
                                      isActiveRole
                                        ? 'bg-emerald-500/20 text-emerald-300 border-emerald-400/60 scale-105'
                                        : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/35'
                                    }`}
                                  >
                                    <Check className="w-3.5 h-3.5" />
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center justify-center w-6 h-6 rounded-full bg-slate-900 text-slate-600 border border-slate-800">
                                    <X className="w-3 h-3" />
                                  </span>
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 2: ABAC POLICY STUDIO & OPA REGO EXPORT                           */}
      {/* ===================================================================== */}
      {activeTab === 'abac_studio' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-slate-100">
                Attribute-Based Access Control (ABAC) Rule Engine
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Priority-ordered policy rules evaluated across Subject, Resource, and Environmental
                attributes on every protected action.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setShowRegoPreview((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
              >
                <Code2 className="w-3.5 h-3.5 text-cyan-400" />
                <span>{showRegoPreview ? 'Hide OPA Rego v1' : 'Inspect OPA Rego v1'}</span>
              </button>
              <button
                type="button"
                onClick={() => setShowPolicyForm((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Create Custom ABAC Policy</span>
              </button>
            </div>
          </div>

          {/* OPA Rego v1 Bundle Panel */}
          {showRegoPreview && (
            <div className="bg-slate-950 border border-cyan-500/35 rounded-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2 bg-slate-900/70">
                <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
                  <Code2 className="w-4 h-4" />
                  <span>package aegiscore.authz — OPA Rego v1 Policy Bundle</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleCopyRego()}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
                  >
                    <Copy className="w-3 h-3" />
                    <span>{regoCopied ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadRego}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-[11px] font-mono text-cyan-200 cursor-pointer"
                  >
                    <Download className="w-3 h-3" />
                    <span>Download .rego</span>
                  </button>
                </div>
              </div>
              <pre className="p-4 text-[11px] font-mono text-emerald-300/95 overflow-x-auto max-h-80 leading-relaxed">
                {regoBundle}
              </pre>
            </div>
          )}

          {/* Create Custom ABAC Policy Form */}
          {showPolicyForm && (
            <form
              onSubmit={handleSavePolicy}
              className="bg-slate-900/90 border border-cyan-500/40 rounded-2xl p-5 space-y-4"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-semibold uppercase tracking-wider text-cyan-300">
                  Define Custom ABAC Attribute Policy Rule
                </span>
                <button
                  type="button"
                  onClick={() => setShowPolicyForm(false)}
                  className="text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="md:col-span-2">
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Policy Rule Name
                  </label>
                  <input
                    type="text"
                    required
                    value={policyName}
                    onChange={(e) => setPolicyName(e.target.value)}
                    placeholder="e.g., Block After-Hours Firewall Rule Mutations"
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Effect
                    </label>
                    <select
                      value={policyEffect}
                      onChange={(e) => setPolicyEffect(e.target.value as 'DENY' | 'ALLOW')}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                    >
                      <option value="DENY">DENY</option>
                      <option value="ALLOW">ALLOW</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Priority
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={1000}
                      value={policyPriority}
                      onChange={(e) => setPolicyPriority(Number(e.target.value))}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Target Action
                  </label>
                  <select
                    value={policyTargetAction}
                    onChange={(e) =>
                      setPolicyTargetAction(e.target.value as RbacPermission | '*')
                    }
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    <option value="*">* (All Actions)</option>
                    {ALL_PERMISSIONS.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.id}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Attribute Selector
                  </label>
                  <select
                    value={policyAttr}
                    onChange={(e) => {
                      const nextAttr = e.target.value as AbacAttributeKey;
                      setPolicyAttr(nextAttr);
                      const found = ATTRIBUTE_KEY_OPTIONS.find((o) => o.key === nextAttr);
                      if (found) setPolicyVal(found.sample);
                    }}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    {ATTRIBUTE_KEY_OPTIONS.map((opt) => (
                      <option key={opt.key} value={opt.key}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Operator
                    </label>
                    <select
                      value={policyOp}
                      onChange={(e) => setPolicyOp(e.target.value as AbacConditionOperator)}
                      className="w-full px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                    >
                      {OPERATOR_OPTIONS.map((op) => (
                        <option key={op.value} value={op.value}>
                          {op.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Value
                    </label>
                    <input
                      type="text"
                      required
                      value={policyVal}
                      onChange={(e) => setPolicyVal(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                    />
                  </div>
                </div>

                <div className="md:col-span-2">
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Description / Rationale
                  </label>
                  <input
                    type="text"
                    value={policyDesc}
                    onChange={(e) => setPolicyDesc(e.target.value)}
                    placeholder="Explain security rationale for auditors and SOC operators..."
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Compliance Control Reference
                  </label>
                  <input
                    type="text"
                    value={policyComplianceRef}
                    onChange={(e) => setPolicyComplianceRef(e.target.value)}
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowPolicyForm(false)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSavingPolicy}
                  className="px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                >
                  {isSavingPolicy ? 'Deploying...' : 'Deploy ABAC Policy'}
                </button>
              </div>
            </form>
          )}

          {/* Policy Cards List */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {abacPolicies.map((policy) => {
              const isPersisted = persistedPolicyIds.has(policy.id);
              const liveStatus = evaluatePolicyLiveStatus(
                policy,
                activeSubject,
                simResource,
                environment
              );
              const isFlashing =
                flashMarker &&
                flashMarker.kind === 'ABAC' &&
                (flashMarker.targetId === policy.id || flashMarker.targetId === 'LIVE_CONTEXT');

              const cardStateClass =
                liveStatus.state === 'DISABLED'
                  ? 'bg-slate-950/60 border-slate-800/60 opacity-65'
                  : liveStatus.state === 'TRIGGERED_DENY'
                  ? 'bg-rose-950/20 border-rose-500/45 abac-policy-card-triggered-deny'
                  : liveStatus.state === 'TRIGGERED_ALLOW'
                  ? 'bg-emerald-950/20 border-emerald-500/45 abac-policy-card-triggered-allow'
                  : 'bg-slate-900/85 border-slate-800 abac-policy-card-armed';

              return (
                <div
                  key={policy.id}
                  className={`rounded-2xl border p-4 abac-policy-card ${cardStateClass} ${
                    isFlashing ? 'abac-policy-card-flash' : ''
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-700 text-[10px] font-mono font-bold text-slate-300">
                          P{policy.priority}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                            policy.effect === 'DENY'
                              ? 'bg-rose-500/15 border-rose-500/45 text-rose-300'
                              : 'bg-emerald-500/15 border-emerald-500/45 text-emerald-300'
                          }`}
                        >
                          {policy.effect}
                        </span>
                        <span className="text-[11px] font-mono text-cyan-400">{policy.id}</span>

                        {/* Live Pulsing Condition Status Pill */}
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold transition-colors ${
                            liveStatus.state === 'TRIGGERED_DENY'
                              ? 'bg-rose-500/15 border-rose-500/50 text-rose-200'
                              : liveStatus.state === 'TRIGGERED_ALLOW'
                              ? 'bg-emerald-500/15 border-emerald-500/45 text-emerald-200'
                              : liveStatus.state === 'ARMED'
                              ? 'bg-cyan-500/10 border-cyan-500/35 text-cyan-200'
                              : 'bg-amber-500/10 border-amber-500/35 text-amber-200'
                          }`}
                        >
                          <span
                            className={
                              liveStatus.state === 'TRIGGERED_DENY'
                                ? 'rbac-status-pulse rbac-status-pulse-rose'
                                : liveStatus.state === 'TRIGGERED_ALLOW'
                                ? 'rbac-status-pulse rbac-status-pulse-emerald'
                                : liveStatus.state === 'ARMED'
                                ? 'rbac-status-pulse rbac-status-pulse-cyan'
                                : 'rbac-status-dot-muted'
                            }
                          />
                          <span>
                            {liveStatus.state === 'TRIGGERED_DENY'
                              ? 'TRIGGERED DENY'
                              : liveStatus.state === 'TRIGGERED_ALLOW'
                              ? 'TRIGGERED ALLOW'
                              : liveStatus.state === 'ARMED'
                              ? 'ARMED'
                              : 'OVERRIDDEN / OFF'}
                          </span>
                        </span>

                        {isPersisted && (
                          <span title="Persisted in Firestore" className="inline-flex">
                            <Cloud className="w-3 h-3 text-emerald-400" />
                          </span>
                        )}
                      </div>
                      <h4 className="text-sm font-semibold text-slate-100">{policy.name}</h4>
                      <p className="text-xs text-slate-400">{policy.description}</p>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => void toggleAbacPolicy(policy.id, !policy.enabled)}
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold transition-colors cursor-pointer ${
                          policy.enabled
                            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
                            : 'bg-amber-500/12 border-amber-500/40 text-amber-200 hover:bg-amber-500/20'
                        }`}
                      >
                        <span
                          className={
                            policy.enabled
                              ? 'rbac-status-pulse rbac-status-pulse-emerald'
                              : 'rbac-status-dot-muted'
                          }
                        />
                        <span>{policy.enabled ? 'ON' : 'OFF'}</span>
                      </button>
                      {!policy.isSystemDefault && (
                        <button
                          type="button"
                          onClick={() => void deleteAbacPolicy(policy.id)}
                          className="p-1.5 rounded bg-slate-800 hover:bg-rose-900/60 text-slate-400 hover:text-rose-300 cursor-pointer"
                          title="Delete custom policy"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Live-Evaluated Attribute Condition Chips */}
                  <div className="mt-3 pt-3 border-t border-slate-800/80 space-y-2">
                    <div className="flex flex-wrap gap-1.5">
                      {liveStatus.conditionStatuses.map((cond, idx) => {
                        const isLiveMatch = policy.enabled && cond.matched;
                        const chipClass = !policy.enabled
                          ? 'bg-slate-950/70 border-slate-800/80 text-slate-500'
                          : isLiveMatch && policy.effect === 'DENY'
                          ? 'bg-rose-500/12 border-rose-500/45 text-rose-100 abac-condition-chip-match-deny'
                          : isLiveMatch
                          ? 'bg-emerald-500/12 border-emerald-500/45 text-emerald-100 abac-condition-chip-match-allow'
                          : 'bg-slate-950 border-slate-800 text-cyan-200';
                        return (
                          <span
                            key={idx}
                            className={`inline-flex flex-wrap items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono abac-condition-chip ${chipClass}`}
                          >
                            <span
                              className={
                                !policy.enabled
                                  ? 'rbac-status-dot-muted'
                                  : isLiveMatch && policy.effect === 'DENY'
                                  ? 'rbac-status-pulse rbac-status-pulse-rose'
                                  : isLiveMatch
                                  ? 'rbac-status-pulse rbac-status-pulse-emerald'
                                  : 'rbac-status-pulse rbac-status-pulse-cyan'
                              }
                            />
                            <span>
                              {cond.attribute}{' '}
                              <span className="text-amber-400">{cond.operator}</span>{' '}
                              <span className="text-emerald-300">{cond.expected}</span>
                            </span>
                            <span
                              className={`text-[10px] px-1.5 py-0.2 rounded ${
                                !policy.enabled
                                  ? 'bg-slate-900 text-slate-500'
                                  : isLiveMatch && policy.effect === 'DENY'
                                  ? 'bg-rose-500/20 text-rose-200'
                                  : isLiveMatch
                                  ? 'bg-emerald-500/20 text-emerald-200'
                                  : 'bg-slate-900 text-slate-400'
                              }`}
                            >
                              now: {cond.actual}
                            </span>
                          </span>
                        );
                      })}
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-400">
                      <span>
                        Actions:{' '}
                        {policy.targetActions.includes('*')
                          ? 'ALL (*)'
                          : policy.targetActions.length > 3
                          ? `${policy.targetActions.length} mutating actions`
                          : policy.targetActions.join(', ')}
                      </span>
                      {policy.complianceRef && (
                        <span className="text-slate-500">{policy.complianceRef}</span>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 3: LIVE PDP WHAT-IF SIMULATOR & EXPRESS SERVER VERIFICATION       */}
      {/* ===================================================================== */}
      {activeTab === 'pdp_simulator' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Request Builder */}
          <div className="xl:col-span-5 bg-slate-900/85 border border-slate-800 rounded-2xl p-5 space-y-4">
            <div>
              <h3 className="text-sm font-bold text-slate-100">
                Policy Decision Request Builder
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Tests the active session persona &amp; environment against any action and target
                resource in real time.
              </p>
            </div>

            <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 text-xs font-mono space-y-1">
              <div className="text-[10px] uppercase text-slate-500">Evaluated Subject</div>
              <div className="text-slate-100 font-semibold">
                {activeSubject.displayName} ({activeSubject.role})
              </div>
              <div className="text-[11px] text-slate-400">
                Tenant: {activeSubject.tenantId} · Clearance: {activeSubject.clearanceLevel} · TPM:{' '}
                {activeSubject.deviceTrustScore} · MFA: {activeSubject.mfaVerified ? 'Yes' : 'No'}
              </div>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Requested Action (RBAC Permission)
                </label>
                <select
                  value={simAction}
                  onChange={(e) => setSimAction(e.target.value as RbacPermission)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  {ALL_PERMISSIONS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.id} — {p.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Resource Type
                  </label>
                  <select
                    value={simResourceType}
                    onChange={(e) =>
                      setSimResourceType(
                        e.target.value as AbacResourceAttributes['resourceType']
                      )
                    }
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    {(
                      [
                        'firewall',
                        'edr',
                        'soar',
                        'pam',
                        'compliance',
                        'legal',
                        'redteam',
                        'rbac',
                        'abac',
                        'billing',
                      ] as const
                    ).map((rt) => (
                      <option key={rt} value={rt}>
                        {rt}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Target Security Zone
                  </label>
                  <select
                    value={simResourceZone}
                    onChange={(e) => setSimResourceZone(e.target.value as PolicySecurityZone)}
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    <option value="IT_CAMPUS">IT_CAMPUS</option>
                    <option value="DMZ">DMZ</option>
                    <option value="OT_SUBNETS">OT_SUBNETS</option>
                    <option value="GLOBAL">GLOBAL</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Target Tenant Boundary
                </label>
                <select
                  value={simResourceTenant}
                  onChange={(e) => setSimResourceTenant(e.target.value)}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                >
                  {TENANT_OPTIONS.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Data Classification
                  </label>
                  <select
                    value={simClassification}
                    onChange={(e) => setSimClassification(e.target.value as SecurityClearance)}
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    {CLEARANCE_OPTIONS.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Asset Criticality
                  </label>
                  <select
                    value={simCriticality}
                    onChange={(e) => setSimCriticality(e.target.value as ResourceCriticality)}
                    className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    <option value="STANDARD">STANDARD</option>
                    <option value="HIGH">HIGH</option>
                    <option value="TIER0_CRITICAL">TIER0_CRITICAL</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                onClick={handleLogSimDecision}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold cursor-pointer"
              >
                <ClipboardList className="w-3.5 h-3.5" />
                <span>Log to Audit Trail</span>
              </button>
              <button
                type="button"
                disabled={isVerifyingServer}
                onClick={() => void handleServerPdpVerify()}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-100 disabled:opacity-50 cursor-pointer"
              >
                <Server className="w-3.5 h-3.5 text-cyan-400" />
                <span>{isVerifyingServer ? 'Verifying...' : 'Verify on Express PDP'}</span>
              </button>
            </div>

            {serverVerifyResult && (
              <div
                className={`p-3 rounded-xl border text-xs font-mono space-y-1 ${
                  serverVerifyResult.ok && serverVerifyResult.result?.decision === 'ALLOW'
                    ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
                    : serverVerifyResult.ok
                    ? 'bg-amber-500/10 border-amber-500/40 text-amber-200'
                    : 'bg-rose-500/10 border-rose-500/40 text-rose-200'
                }`}
              >
                <div className="font-bold flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5" />
                  <span>
                    {serverVerifyResult.ok
                      ? `Express Server PDP Verdict: ${serverVerifyResult.result?.decision}`
                      : 'Express Server PDP Notice'}
                  </span>
                </div>
                <div className="text-[11px] opacity-90">
                  {serverVerifyResult.ok
                    ? serverVerifyResult.result?.reason
                    : serverVerifyResult.error}
                </div>
                {user && serverVerifyResult.ok && !isAdmin && (
                  <div className="text-[10px] text-slate-300 pt-1">
                    Note: Non-admin tokens are strictly evaluated against your verified server-side
                    token role, ignoring simulated client persona claims.
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Live Verdict & Rule Trace */}
          <div className="xl:col-span-7 space-y-4">
            <div
              className={`rounded-2xl border p-5 pdp-verdict-card ${
                liveSimDecision.decision === 'ALLOW'
                  ? 'bg-emerald-950/35 border-emerald-500/45'
                  : 'bg-rose-950/35 border-rose-500/50'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  {liveSimDecision.decision === 'ALLOW' ? (
                    <CheckCircle2 className="w-8 h-8 text-emerald-400 shrink-0" />
                  ) : (
                    <XCircle className="w-8 h-8 text-rose-400 shrink-0" />
                  )}
                  <div>
                    <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                      PDP Decision ({liveSimDecision.combiningAlgorithm})
                    </div>
                    <div
                      className={`text-xl font-bold font-mono ${
                        liveSimDecision.decision === 'ALLOW'
                          ? 'text-emerald-300'
                          : 'text-rose-300'
                      }`}
                    >
                      {liveSimDecision.decision}
                    </div>
                  </div>
                </div>
                <div className="text-right font-mono text-[11px] text-slate-400">
                  <div>
                    RBAC Baseline:{' '}
                    <span
                      className={
                        liveSimDecision.rbacGranted ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold'
                      }
                    >
                      {liveSimDecision.rbacGranted ? 'GRANTED' : 'NOT GRANTED'}
                    </span>
                  </div>
                  <div className="tabular-nums">Eval Latency: {liveSimDecision.latencyUs} µs</div>
                </div>
              </div>
              <p className="mt-3 text-xs font-mono text-slate-200 bg-slate-950/60 border border-slate-800/80 rounded-lg px-3 py-2">
                {liveSimDecision.reason}
              </p>
            </div>

            {/* Per-Policy Evaluation Trace */}
            <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 text-xs font-mono font-semibold uppercase tracking-wider text-slate-300">
                ABAC Rule Evaluation Trace ({liveSimDecision.ruleTraces.filter((r) => r.applicable).length}{' '}
                Applicable Policies)
              </div>
              <div className="divide-y divide-slate-800/70 max-h-[420px] overflow-y-auto">
                {liveSimDecision.ruleTraces.map((trace) => (
                  <div
                    key={trace.policyId}
                    className={`px-4 py-3 text-xs abac-condition-chip ${
                      !trace.applicable
                        ? 'opacity-45'
                        : trace.matched && trace.effect === 'DENY'
                        ? 'bg-rose-500/10'
                        : trace.matched
                        ? 'bg-emerald-500/10'
                        : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={
                            !trace.applicable
                              ? 'rbac-status-dot-muted'
                              : trace.matched && trace.effect === 'DENY'
                              ? 'rbac-status-pulse rbac-status-pulse-rose'
                              : trace.matched
                              ? 'rbac-status-pulse rbac-status-pulse-emerald'
                              : 'rbac-status-pulse rbac-status-pulse-cyan'
                          }
                        />
                        <span className="font-mono text-[11px] text-cyan-400">
                          {trace.policyId}
                        </span>
                        <span className="font-semibold text-slate-100 truncate">
                          {trace.policyName}
                        </span>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold shrink-0 ${
                          !trace.applicable
                            ? 'bg-slate-800 text-slate-500'
                            : trace.matched && trace.effect === 'DENY'
                            ? 'bg-rose-500/20 text-rose-300 border border-rose-500/45'
                            : trace.matched
                            ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/45'
                            : 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {!trace.applicable
                          ? 'NOT APPLICABLE'
                          : trace.matched
                          ? `TRIGGERED ${trace.effect}`
                          : 'NO MATCH'}
                      </span>
                    </div>

                    {trace.applicable && trace.conditionResults.length > 0 && (
                      <div className="mt-2 space-y-1">
                        {trace.conditionResults.map((c, i) => (
                          <div
                            key={i}
                            className={`flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono px-2.5 py-1 rounded border abac-condition-chip ${
                              c.passed && trace.effect === 'DENY'
                                ? 'bg-rose-500/10 border-rose-500/35'
                                : c.passed
                                ? 'bg-emerald-500/10 border-emerald-500/35'
                                : 'bg-slate-950/60 border-slate-800/70'
                            }`}
                          >
                            <span className="text-slate-300 flex items-center gap-1.5">
                              <span
                                className={
                                  c.passed && trace.effect === 'DENY'
                                    ? 'rbac-status-pulse rbac-status-pulse-rose'
                                    : c.passed
                                    ? 'rbac-status-pulse rbac-status-pulse-emerald'
                                    : 'rbac-status-dot-muted'
                                }
                              />
                              <span>
                                {c.attribute} <span className="text-amber-400">{c.operator}</span>{' '}
                                <span className="text-cyan-300">{c.expected}</span>
                              </span>
                            </span>
                            <span className={c.passed ? 'text-amber-300 font-semibold' : 'text-slate-500'}>
                              actual: {c.actual} ({c.passed ? 'TRUE' : 'FALSE'})
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 3: PAM & ENTERPRISE IAM GOVERNANCE                                */}
      {/* ===================================================================== */}
      {activeTab === 'pam_iam' && <PamIamGovernancePanel />}

      {/* ===================================================================== */}
      {/* TAB 5: INTERACTIVE REAL-TIME AUDIT TRAIL VIEWER                       */}
      {/* ===================================================================== */}
      {activeTab === 'audit_log' && (
        <RbacAuditTrailViewer
          initialCategoryFilter={
            isolateEscalationsInAudit ? 'PRIVILEGE_ESCALATION' : 'ALL'
          }
          onCategoryFilterChange={(next) =>
            setIsolateEscalationsInAudit(next === 'PRIVILEGE_ESCALATION')
          }
        />
      )}

      {/* ===================================================================== */}
      {/* TAB 6: EU SOVEREIGN DATA CENTER & ON-PREMISES DEPLOYMENT ADVISOR      */}
      {/* ===================================================================== */}
      {activeTab === 'sovereign_dc' && <EuSovereignDcAdvisorPanel />}
    </div>
  );
};
