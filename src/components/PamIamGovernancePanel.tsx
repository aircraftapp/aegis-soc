import React, { useState, useEffect, useMemo } from 'react';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cloud,
  Fingerprint,
  Key,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Unlock,
  UserCheck,
  X,
  XCircle,
} from 'lucide-react';
import {
  db,
  OperationType,
  handleFirestoreError,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import {
  PersistedPrivilegedSession,
  PrivilegedSessionStatus,
  PrivilegedTargetTier,
  useFirebase,
} from '../context/FirebaseContext';
import { useAccessControl } from '../context/AccessControlContext';
import { RBAC_ROLES, RbacRoleId } from '../lib/accessControl';
import { Pkcs11ThalesHsmConsole } from './Pkcs11ThalesHsmConsole';
import { HsmClusterCommandPanel } from './HsmClusterCommandPanel';

type PamIamSubTab = 'pam_jit' | 'iam_lifecycle' | 'pkcs11_hsm';

type IamCredentialType =
  | 'FIDO2_PASSKEY'
  | 'SERVICE_API_KEY'
  | 'MTLS_WORKLOAD_CERT'
  | 'OIDC_SCIM_FEDERATION';

type IamCredentialStatus = 'ACTIVE' | 'ROTATING' | 'SUSPENDED' | 'REVOKED';
type IamReviewStatus = 'CERTIFIED' | 'DUE_REVIEW' | 'FLAGGED';

interface IamManagedCredential {
  id: string;
  ownerId: string;
  credentialId: string;
  principalName: string;
  principalEmail: string;
  credentialType: IamCredentialType;
  boundRole: RbacRoleId;
  mfaEnforced: boolean;
  keyFingerprint: string;
  rotationCount: number;
  status: IamCredentialStatus;
  reviewStatus: IamReviewStatus;
  expiresAtLabel: string;
  persistedInFirestore: boolean;
}

interface PamVaultAccount {
  id: string;
  accountName: string;
  targetAsset: string;
  tier: PrivilegedTargetTier;
  protocol: 'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE';
  fingerprint: string;
  rotations: number;
  lastRotatedLabel: string;
  breakGlassSealed: boolean;
}

const BOOTSTRAP_ADMIN_EMAIL = 'umoorjani.msv@gmail.com';

const TARGET_TIER_OPTIONS: Array<{ value: PrivilegedTargetTier; label: string }> = [
  { value: 'TIER0_FIREWALL_KERNEL', label: 'Tier-0 Firewall Kernel' },
  { value: 'HSM_KMS_ROOT', label: 'Tier-0 HSM / KMS Root CA' },
  { value: 'OT_SCADA_DIODE', label: 'Tier-1 OT / SCADA Diode' },
  { value: 'TRANSATLANTIC_BACKHAUL', label: 'Transatlantic Backhaul' },
  { value: 'AERO_MARITIME_NAV', label: 'Aero / Maritime Nav Enclave' },
];

const PROTOCOL_OPTIONS: Array<{
  value: 'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE';
  label: string;
}> = [
  { value: 'SSH_CERT', label: 'Ephemeral SSH Certificate' },
  { value: 'HTTPS_MTLS', label: 'Mutual TLS Admin API' },
  { value: 'HSM_QUORUM', label: 'HSM 3-of-5 Quorum Console' },
  { value: 'OT_DIODE_CONSOLE', label: 'OT Data-Diode Jump Host' },
];

const IAM_CREDENTIAL_TYPE_META: Record<
  IamCredentialType,
  { label: string; shortLabel: string; badgeClass: string }
> = {
  FIDO2_PASSKEY: {
    label: 'FIDO2 / WebAuthn Hardware Key',
    shortLabel: 'FIDO2 PASSKEY',
    badgeClass: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200',
  },
  MTLS_WORKLOAD_CERT: {
    label: 'X.509 mTLS Workload Certificate',
    shortLabel: 'mTLS CERT',
    badgeClass: 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200',
  },
  SERVICE_API_KEY: {
    label: 'Scoped Service API Credential',
    shortLabel: 'SERVICE KEY',
    badgeClass: 'bg-amber-500/15 border-amber-500/40 text-amber-200',
  },
  OIDC_SCIM_FEDERATION: {
    label: 'OIDC / SAML / SCIM 2.0 Federation',
    shortLabel: 'OIDC / SCIM',
    badgeClass: 'bg-purple-500/15 border-purple-500/40 text-purple-200',
  },
};

const ROLE_OPTIONS: RbacRoleId[] = [
  'SUPER_ADMIN',
  'SOC_LEAD',
  'NETOPS_ENGINEER',
  'OT_ICS_OPERATOR',
  'COMPLIANCE_AUDITOR',
  'READ_ONLY_ANALYST',
];

const SEED_PAM_SESSIONS: PersistedPrivilegedSession[] = [
  {
    id: 'PAM-SEED-001',
    ownerId: 'seed',
    sessionId: 'PAM-SEED-001',
    requester: 'marcus.vance@aegiscore.eu',
    targetAsset: 'obsd-gw-paris-01.eu.aegiscore',
    targetTier: 'TIER0_FIREWALL_KERNEL',
    protocol: 'SSH_CERT',
    ttlMinutes: 30,
    justification: 'Emergency PF anchor table flush during active DDoS mitigation window.',
    approver: 'ciso.approver@aegiscore.eu',
    status: 'ACTIVE',
    complianceFrameworks: ['DORA Art. 9', 'NIST SP 800-53 AC-6'],
    auditHash: 'sha256:9f4e2a8c7d10b5e4c2a1983f71b6e4d2',
    createdAtLabel: 'Active · 12m ago',
    updatedAtLabel: 'Approved · 10m ago',
  },
  {
    id: 'PAM-SEED-002',
    ownerId: 'seed',
    sessionId: 'PAM-SEED-002',
    requester: 'h.lindqvist@aegiscore.eu',
    targetAsset: 'scada-diode-frankfurt-02',
    targetTier: 'OT_SCADA_DIODE',
    protocol: 'OT_DIODE_CONSOLE',
    ttlMinutes: 15,
    justification: 'Purdue L2 PLC firmware signature verification inside scheduled OT maintenance.',
    approver: 'Awaiting Four-Eyes Approver',
    status: 'PENDING_APPROVAL',
    complianceFrameworks: ['IEC 62443-3-3', 'NIS2 Art. 21'],
    auditHash: 'sha256:4a7c8b91e2f054d3a6c1b7e890f3c2d1',
    createdAtLabel: 'Requested · 4m ago',
    updatedAtLabel: 'Pending 4-Eyes',
  },
];

const INITIAL_VAULT_ACCOUNTS: PamVaultAccount[] = [
  {
    id: 'VLT-001',
    accountName: 'svc-pf-kernel-root',
    targetAsset: 'OpenBSD Core Cluster (Paris / Frankfurt)',
    tier: 'TIER0_FIREWALL_KERNEL',
    protocol: 'SSH_CERT',
    fingerprint: 'ed25519:a4f9c2e8:71b0d53a',
    rotations: 14,
    lastRotatedLabel: '6h ago · Auto-Vault',
    breakGlassSealed: true,
  },
  {
    id: 'VLT-002',
    accountName: 'hsm-quorum-root-ca',
    targetAsset: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) FIPS 140-3 Root HSM',
    tier: 'HSM_KMS_ROOT',
    protocol: 'HSM_QUORUM',
    fingerprint: 'sha256:c81e728d:9d4c2f63',
    rotations: 8,
    lastRotatedLabel: '2d ago · 4-Eyes Ceremony',
    breakGlassSealed: true,
  },
  {
    id: 'VLT-003',
    accountName: 'ot-scada-diode-breakglass',
    targetAsset: 'Purdue L2 Energy Substation Diode',
    tier: 'OT_SCADA_DIODE',
    protocol: 'OT_DIODE_CONSOLE',
    fingerprint: 'ed25519:3e9b11f4:62a0e819',
    rotations: 11,
    lastRotatedLabel: '18h ago · Dual Custody',
    breakGlassSealed: true,
  },
];

const SEED_IAM_CREDENTIALS: IamManagedCredential[] = [
  {
    id: 'IAM-SEED-001',
    ownerId: 'seed',
    credentialId: 'IAM-SEED-001',
    principalName: 'Okta Sovereign EU IdP (SCIM 2.0)',
    principalEmail: 'idp-scim-sync@aegiscore.eu',
    credentialType: 'OIDC_SCIM_FEDERATION',
    boundRole: 'SOC_LEAD',
    mfaEnforced: true,
    keyFingerprint: 'jwks:rs256:88a1f3c9:2d44e10b',
    rotationCount: 9,
    status: 'ACTIVE',
    reviewStatus: 'CERTIFIED',
    expiresAtLabel: 'Auto-rotates in 19d',
    persistedInFirestore: false,
  },
  {
    id: 'IAM-SEED-002',
    ownerId: 'seed',
    credentialId: 'IAM-SEED-002',
    principalName: 'Elena Rostova · YubiKey 5C FIPS',
    principalEmail: 'elena.rostova@aegiscore.eu',
    credentialType: 'FIDO2_PASSKEY',
    boundRole: 'NETOPS_ENGINEER',
    mfaEnforced: true,
    keyFingerprint: 'fido2:es256:5c7e90a1:f20b61d4',
    rotationCount: 3,
    status: 'ACTIVE',
    reviewStatus: 'CERTIFIED',
    expiresAtLabel: 'Hardware Resident Key',
    persistedInFirestore: false,
  },
  {
    id: 'IAM-SEED-003',
    ownerId: 'seed',
    credentialId: 'IAM-SEED-003',
    principalName: 'soar-playbook-executor.svc',
    principalEmail: 'soar-automation@aegiscore.eu',
    credentialType: 'MTLS_WORKLOAD_CERT',
    boundRole: 'NETOPS_ENGINEER',
    mfaEnforced: true,
    keyFingerprint: 'x509:ecdsa384:9b31d20e:4c8a77f5',
    rotationCount: 22,
    status: 'ACTIVE',
    reviewStatus: 'DUE_REVIEW',
    expiresAtLabel: 'SPIFFE TTL 24h',
    persistedInFirestore: false,
  },
  {
    id: 'IAM-SEED-004',
    ownerId: 'seed',
    credentialId: 'IAM-SEED-004',
    principalName: 'legacy-siem-ingestor-token',
    principalEmail: 'siem-connector@aegiscore.eu',
    credentialType: 'SERVICE_API_KEY',
    boundRole: 'READ_ONLY_ANALYST',
    mfaEnforced: false,
    keyFingerprint: 'ak:sha256:1d7a44b2:9e3c08a1',
    rotationCount: 1,
    status: 'ACTIVE',
    reviewStatus: 'FLAGGED',
    expiresAtLabel: 'Expires in 6d · Rotate',
    persistedInFirestore: false,
  },
];

function generateFingerprint(prefix: string): string {
  const bytes = new Uint8Array(8);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${prefix}:${hex.slice(0, 8)}:${hex.slice(8, 16)}`;
}

export const PamIamGovernancePanel: React.FC = () => {
  const {
    user,
    isAdmin,
    privilegedSessions,
    requestPrivilegedSession,
    updatePrivilegedSessionStatus,
  } = useFirebase();
  const { activeSubject, recordGovernanceEvent } = useAccessControl();

  const [subTab, setSubTab] = useState<PamIamSubTab>('pam_jit');
  const [notice, setNotice] = useState<{ tone: 'emerald' | 'amber' | 'rose'; text: string } | null>(
    null
  );

  // PAM State (local fallback merged with Firestore privilegedSessions)
  const [localPamSessions, setLocalPamSessions] =
    useState<PersistedPrivilegedSession[]>(SEED_PAM_SESSIONS);
  const [vaultAccounts, setVaultAccounts] = useState<PamVaultAccount[]>(INITIAL_VAULT_ACCOUNTS);
  const [showJitForm, setShowJitForm] = useState(false);
  const [jitAsset, setJitAsset] = useState('obsd-gw-frankfurt-02.eu.aegiscore');
  const [jitTier, setJitTier] = useState<PrivilegedTargetTier>('TIER0_FIREWALL_KERNEL');
  const [jitProtocol, setJitProtocol] = useState<
    'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE'
  >('SSH_CERT');
  const [jitTtl, setJitTtl] = useState<number>(30);
  const [jitJustification, setJitJustification] = useState(
    'Time-bounded kernel firewall policy verification during active incident containment.'
  );
  const [isSubmittingJit, setIsSubmittingJit] = useState(false);

  // IAM State (Firestore /iamCredentials synced + baseline seed credentials)
  const [firestoreIamCreds, setFirestoreIamCreds] = useState<IamManagedCredential[]>([]);
  const [localIamCreds, setLocalIamCreds] = useState<IamManagedCredential[]>(SEED_IAM_CREDENTIALS);
  const [iamTypeFilter, setIamTypeFilter] = useState<'ALL' | IamCredentialType>('ALL');
  const [showIamForm, setShowIamForm] = useState(false);
  const [iamName, setIamName] = useState('');
  const [iamEmail, setIamEmail] = useState('');
  const [iamType, setIamType] = useState<IamCredentialType>('FIDO2_PASSKEY');
  const [iamRole, setIamRole] = useState<RbacRoleId>('NETOPS_ENGINEER');
  const [iamMfa, setIamMfa] = useState(true);
  const [iamExpiry, setIamExpiry] = useState('Auto-rotates in 30d');
  const [isSubmittingIam, setIsSubmittingIam] = useState(false);

  const isVerifiedSignedIn = Boolean(user && user.emailVerified);
  const isBootstrapAdmin = Boolean(
    user && user.emailVerified && user.email === BOOTSTRAP_ADMIN_EMAIL
  );

  // Real-time Firestore listener for /iamCredentials (auth-gated, owner-scoped, bounded limit(50))
  useEffect(() => {
    if (!user || !user.emailVerified) {
      setFirestoreIamCreds([]);
      return;
    }

    const colRef = collection(db, 'iamCredentials');
    const q = isBootstrapAdmin
      ? query(colRef, orderBy('updatedAt', 'desc'), limit(50))
      : query(colRef, where('ownerId', '==', user.uid), orderBy('updatedAt', 'desc'), limit(50));

    const unsubscribe = onSnapshot(
      q,
      (snapshot) => {
        const docs: IamManagedCredential[] = snapshot.docs.map((snap) => {
          const d = snap.data();
          return {
            id: snap.id,
            ownerId: String(d.ownerId || user.uid),
            credentialId: String(d.credentialId || snap.id),
            principalName: String(d.principalName || 'Managed Principal'),
            principalEmail: String(d.principalEmail || 'principal@aegiscore.eu'),
            credentialType: (d.credentialType as IamCredentialType) || 'SERVICE_API_KEY',
            boundRole: (d.boundRole as RbacRoleId) || 'READ_ONLY_ANALYST',
            mfaEnforced: Boolean(d.mfaEnforced),
            keyFingerprint: String(d.keyFingerprint || 'sha256:00000000:00000000'),
            rotationCount: typeof d.rotationCount === 'number' ? d.rotationCount : 0,
            status: (d.status as IamCredentialStatus) || 'ACTIVE',
            reviewStatus: (d.reviewStatus as IamReviewStatus) || 'CERTIFIED',
            expiresAtLabel: String(d.expiresAtLabel || '30d'),
            persistedInFirestore: true,
          };
        });
        setFirestoreIamCreds(docs);
      },
      (err) => {
        console.error('IAM credentials listener error:', err);
      }
    );

    return () => unsubscribe();
  }, [user, isBootstrapAdmin]);

  // Merged PAM sessions (Firestore first, then non-duplicate local sessions)
  const mergedPamSessions = useMemo(() => {
    const fsIds = new Set(privilegedSessions.map((s) => s.sessionId));
    return [
      ...privilegedSessions,
      ...localPamSessions.filter((s) => !fsIds.has(s.sessionId)),
    ];
  }, [privilegedSessions, localPamSessions]);

  // Merged IAM credentials (Firestore first, then non-duplicate local credentials)
  const mergedIamCreds = useMemo(() => {
    const fsIds = new Set(firestoreIamCreds.map((c) => c.credentialId));
    return [...firestoreIamCreds, ...localIamCreds.filter((c) => !fsIds.has(c.credentialId))];
  }, [firestoreIamCreds, localIamCreds]);

  const filteredIamCreds = useMemo(() => {
    if (iamTypeFilter === 'ALL') return mergedIamCreds;
    return mergedIamCreds.filter((c) => c.credentialType === iamTypeFilter);
  }, [mergedIamCreds, iamTypeFilter]);

  // KPI metrics
  const pamStats = useMemo(() => {
    const active = mergedPamSessions.filter((s) => s.status === 'ACTIVE').length;
    const pending = mergedPamSessions.filter((s) => s.status === 'PENDING_APPROVAL').length;
    return { active, pending, vaulted: vaultAccounts.length };
  }, [mergedPamSessions, vaultAccounts.length]);

  const iamStats = useMemo(() => {
    const active = mergedIamCreds.filter((c) => c.status === 'ACTIVE').length;
    const mfaCovered = mergedIamCreds.filter((c) => c.status === 'ACTIVE' && c.mfaEnforced).length;
    const reviewDue = mergedIamCreds.filter(
      (c) => c.status === 'ACTIVE' && (c.reviewStatus === 'DUE_REVIEW' || c.reviewStatus === 'FLAGGED')
    ).length;
    const mfaPct = active > 0 ? Math.round((mfaCovered / active) * 100) : 100;
    return { total: mergedIamCreds.length, active, mfaPct, reviewDue };
  }, [mergedIamCreds]);

  // PAM Handlers
  const handleRequestJitElevation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!jitAsset.trim() || !jitJustification.trim()) {
      setNotice({ tone: 'amber', text: 'Specify both a target asset and elevation justification.' });
      return;
    }
    setIsSubmittingJit(true);
    setNotice(null);

    const auditHash = generateFingerprint('sha256');
    const frameworks = ['DORA Art. 9', 'NIST SP 800-53 AC-6', 'ISO 27001 A.8.2'];

    try {
      if (isVerifiedSignedIn) {
        const createdId = await requestPrivilegedSession({
          requester: activeSubject.email,
          targetAsset: jitAsset.trim(),
          targetTier: jitTier,
          protocol: jitProtocol,
          ttlMinutes: jitTtl,
          justification: jitJustification.trim(),
          complianceFrameworks: frameworks,
          auditHash,
        });
        setNotice({
          tone: 'emerald',
          text: `JIT privileged session ${createdId} persisted to Firestore and queued for 4-Eyes approval.`,
        });
      } else {
        const localId = `PAM-${Date.now().toString().slice(-6)}`;
        const newSession: PersistedPrivilegedSession = {
          id: localId,
          ownerId: 'local-session',
          sessionId: localId,
          requester: activeSubject.email,
          targetAsset: jitAsset.trim(),
          targetTier: jitTier,
          protocol: jitProtocol,
          ttlMinutes: jitTtl,
          justification: jitJustification.trim(),
          approver: 'Awaiting Four-Eyes Approver',
          status: 'PENDING_APPROVAL',
          complianceFrameworks: frameworks,
          auditHash,
          createdAtLabel: 'Just now',
          updatedAtLabel: 'Pending 4-Eyes',
        };
        setLocalPamSessions((prev) => [newSession, ...prev]);
        setNotice({
          tone: 'emerald',
          text: `JIT privileged session ${localId} queued for 4-Eyes approval (sign in for Firestore persistence).`,
        });
      }

      recordGovernanceEvent({
        eventType: 'PRIVILEGE_ESCALATION',
        severity: 'ELEVATED',
        targetPrincipal: `${activeSubject.email} → ${jitAsset.trim()}`,
        previousState: `Standing Role: ${activeSubject.role} (Zero Standing Privilege)`,
        newState: `PENDING 4-EYES · ${jitTier} via ${jitProtocol} (${jitTtl}m TTL)`,
        summary: `PAM Just-In-Time elevation requested for ${jitAsset.trim()}: ${jitJustification.trim()}`,
        policyRef: 'PAM JIT Workflow · NIST SP 800-53 AC-6(2)',
      });

      setShowJitForm(false);
    } catch (err) {
      setNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to submit PAM JIT elevation request.',
      });
    } finally {
      setIsSubmittingJit(false);
    }
  };

  const handleUpdatePamStatus = async (
    session: PersistedPrivilegedSession,
    nextStatus: 'ACTIVE' | 'REVOKED'
  ) => {
    const isPersistedDoc = privilegedSessions.some((s) => s.sessionId === session.sessionId);
    const approverEmail = user?.email || activeSubject.email;

    try {
      if (isPersistedDoc && isVerifiedSignedIn) {
        await updatePrivilegedSessionStatus(
          session.sessionId,
          nextStatus,
          nextStatus === 'ACTIVE' ? approverEmail : undefined
        );
      } else {
        setLocalPamSessions((prev) =>
          prev.map((s) =>
            s.sessionId === session.sessionId
              ? {
                  ...s,
                  status: nextStatus,
                  approver: nextStatus === 'ACTIVE' ? approverEmail : s.approver,
                  updatedAtLabel: nextStatus === 'ACTIVE' ? 'Approved · Just now' : 'Revoked · Just now',
                }
              : s
          )
        );
      }

      recordGovernanceEvent({
        eventType: nextStatus === 'ACTIVE' ? 'PERMISSION_OVERRIDE' : 'PRIVILEGE_ESCALATION',
        severity: nextStatus === 'ACTIVE' ? 'CRITICAL' : 'ELEVATED',
        targetPrincipal: `${session.requester} · ${session.targetAsset}`,
        previousState: `PAM Session ${session.sessionId} · ${session.status}`,
        newState:
          nextStatus === 'ACTIVE'
            ? `ACTIVE JIT ELEVATION · Approved by ${approverEmail} (${session.ttlMinutes}m TTL)`
            : `TERMINATED / REVOKED · Ephemeral certificate invalidated`,
        summary:
          nextStatus === 'ACTIVE'
            ? `Four-Eyes approval granted for JIT session ${session.sessionId} on ${session.targetAsset}; encrypted session recording active.`
            : `Privileged JIT session ${session.sessionId} revoked immediately and ephemeral credentials purged.`,
        policyRef: 'PAM 4-Eyes Vault · DORA Art. 9',
        overrideFlag: nextStatus === 'ACTIVE',
      });

      setNotice({
        tone: nextStatus === 'ACTIVE' ? 'emerald' : 'amber',
        text:
          nextStatus === 'ACTIVE'
            ? `Session ${session.sessionId} approved via 4-Eyes and active for ${session.ttlMinutes} minutes.`
            : `Session ${session.sessionId} immediately revoked and logged to the audit trail.`,
      });
    } catch (err) {
      setNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to update PAM session status.',
      });
    }
  };

  const handleRotateVaultAccount = (account: PamVaultAccount) => {
    const nextFp = generateFingerprint(account.protocol === 'HSM_QUORUM' ? 'sha256' : 'ed25519');
    setVaultAccounts((prev) =>
      prev.map((v) =>
        v.id === account.id
          ? {
              ...v,
              fingerprint: nextFp,
              rotations: v.rotations + 1,
              lastRotatedLabel: 'Just now · Cryptographic Rotate',
            }
          : v
      )
    );
    recordGovernanceEvent({
      eventType: 'ROLE_ASSIGNMENT',
      severity: 'INFO',
      targetPrincipal: `${account.accountName} (${account.targetAsset})`,
      previousState: `Vault Key ${account.fingerprint} (v${account.rotations})`,
      newState: `Rotated Vault Key ${nextFp} (v${account.rotations + 1})`,
      summary: `PAM Vault rotated Tier-0 break-glass secret for ${account.accountName} with zero-downtime dual custody.`,
      policyRef: 'PAM Vault Key Rotation · NIST SP 800-57',
    });
    setNotice({
      tone: 'emerald',
      text: `Vaulted credential ${account.accountName} rotated to ${nextFp}.`,
    });
  };

  // IAM Handlers
  const handleIssueIamCredential = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!iamName.trim() || !iamEmail.trim()) {
      setNotice({ tone: 'amber', text: 'Enter both a principal name and email/identifier.' });
      return;
    }
    if (!isAdmin && iamRole === 'SUPER_ADMIN') {
      recordGovernanceEvent({
        eventType: 'PRIVILEGE_ESCALATION',
        severity: 'CRITICAL',
        targetPrincipal: `${iamName.trim()} (${iamEmail.trim()})`,
        previousState: `Caller Role: ${activeSubject.role}`,
        newState: 'BLOCKED → Attempted IAM credential binding to SUPER_ADMIN',
        summary:
          'Anti-privilege-escalation policy blocked non-admin issuance of a SUPER_ADMIN IAM credential.',
        policyRef: 'Firestore Rule #21 · Least Privilege IAM',
        escalationBlocked: true,
      });
      setNotice({
        tone: 'rose',
        text: 'Blocked: non-admin operators cannot issue SUPER_ADMIN IAM credentials.',
      });
      return;
    }

    setIsSubmittingIam(true);
    setNotice(null);

    const credId = sanitizeFirestoreId(
      `IAM-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 900 + 100)}`
    );
    const fpPrefix =
      iamType === 'FIDO2_PASSKEY'
        ? 'fido2'
        : iamType === 'MTLS_WORKLOAD_CERT'
        ? 'x509'
        : iamType === 'OIDC_SCIM_FEDERATION'
        ? 'jwks'
        : 'ak';
    const keyFingerprint = generateFingerprint(fpPrefix);

    try {
      if (isVerifiedSignedIn && user) {
        const path = `iamCredentials/${credId}`;
        try {
          await setDoc(doc(db, 'iamCredentials', credId), {
            ownerId: user.uid,
            credentialId: credId,
            principalName: truncateString(iamName, 120, 'Managed Principal'),
            principalEmail: truncateString(iamEmail, 160, 'principal@aegiscore.eu'),
            credentialType: iamType,
            boundRole: iamRole,
            mfaEnforced: iamMfa,
            keyFingerprint,
            rotationCount: 0,
            status: 'ACTIVE',
            reviewStatus: 'CERTIFIED',
            expiresAtLabel: truncateString(iamExpiry, 64, '30d'),
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.CREATE, path);
        }
        setNotice({
          tone: 'emerald',
          text: `IAM credential ${credId} provisioned and persisted to Firestore.`,
        });
      } else {
        const localCred: IamManagedCredential = {
          id: credId,
          ownerId: 'local-session',
          credentialId: credId,
          principalName: iamName.trim(),
          principalEmail: iamEmail.trim(),
          credentialType: iamType,
          boundRole: iamRole,
          mfaEnforced: iamMfa,
          keyFingerprint,
          rotationCount: 0,
          status: 'ACTIVE',
          reviewStatus: 'CERTIFIED',
          expiresAtLabel: iamExpiry.trim() || '30d',
          persistedInFirestore: false,
        };
        setLocalIamCreds((prev) => [localCred, ...prev]);
        setNotice({
          tone: 'emerald',
          text: `IAM credential ${credId} provisioned in active session (sign in for Firestore persistence).`,
        });
      }

      recordGovernanceEvent({
        eventType: 'ROLE_ASSIGNMENT',
        severity: iamMfa ? 'INFO' : 'ELEVATED',
        targetPrincipal: `${iamName.trim()} (${iamEmail.trim()})`,
        previousState: 'Unprovisioned IAM Credential',
        newState: `ACTIVE · ${iamType} · Role ${iamRole} · MFA ${iamMfa ? 'ENFORCED' : 'EXEMPT'}`,
        summary: `Provisioned IAM ${IAM_CREDENTIAL_TYPE_META[iamType].shortLabel} credential ${credId} (${keyFingerprint}) bound to ${iamRole}.`,
        policyRef: 'IAM Lifecycle · NIST SP 800-63B',
      });

      setShowIamForm(false);
      setIamName('');
      setIamEmail('');
    } catch (err) {
      setNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to provision IAM credential.',
      });
    } finally {
      setIsSubmittingIam(false);
    }
  };

  const mutateIamCredential = async (
    cred: IamManagedCredential,
    patch: Partial<
      Pick<
        IamManagedCredential,
        'mfaEnforced' | 'keyFingerprint' | 'rotationCount' | 'status' | 'reviewStatus' | 'expiresAtLabel'
      >
    >,
    auditMeta: {
      eventType: 'ROLE_ASSIGNMENT' | 'PRIVILEGE_ESCALATION' | 'PERMISSION_OVERRIDE';
      severity: 'INFO' | 'ELEVATED' | 'CRITICAL';
      previousState: string;
      newState: string;
      summary: string;
      overrideFlag?: boolean;
    },
    successMessage: string
  ) => {
    if (cred.status === 'REVOKED' && !isAdmin) {
      setNotice({
        tone: 'rose',
        text: `Terminal revocation lock: credential ${cred.credentialId} is permanently REVOKED.`,
      });
      return;
    }

    try {
      if (cred.persistedInFirestore && isVerifiedSignedIn) {
        const path = `iamCredentials/${cred.credentialId}`;
        try {
          await updateDoc(doc(db, 'iamCredentials', cred.credentialId), {
            ...patch,
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      } else {
        setLocalIamCreds((prev) =>
          prev.map((item) =>
            item.credentialId === cred.credentialId ? { ...item, ...patch } : item
          )
        );
      }

      recordGovernanceEvent({
        eventType: auditMeta.eventType,
        severity: auditMeta.severity,
        targetPrincipal: `${cred.principalName} (${cred.credentialId})`,
        previousState: auditMeta.previousState,
        newState: auditMeta.newState,
        summary: auditMeta.summary,
        policyRef: 'IAM Governance · Firestore Rule #21',
        overrideFlag: auditMeta.overrideFlag,
      });

      setNotice({ tone: 'emerald', text: successMessage });
    } catch (err) {
      setNotice({
        tone: 'rose',
        text: err instanceof Error ? err.message : 'Unable to update IAM credential.',
      });
    }
  };

  const handleRotateIamKey = (cred: IamManagedCredential) => {
    const nextFp = generateFingerprint(cred.keyFingerprint.split(':')[0] || 'key');
    const nextCount = cred.rotationCount + 1;
    void mutateIamCredential(
      cred,
      {
        keyFingerprint: nextFp,
        rotationCount: nextCount,
        reviewStatus: 'CERTIFIED',
        expiresAtLabel: 'Rotated · Valid 30d',
      },
      {
        eventType: 'ROLE_ASSIGNMENT',
        severity: 'INFO',
        previousState: `Key ${cred.keyFingerprint} (rot #${cred.rotationCount})`,
        newState: `Key ${nextFp} (rot #${nextCount}) · CERTIFIED`,
        summary: `Cryptographically rotated IAM credential ${cred.credentialId} for ${cred.principalName}.`,
      },
      `Rotated ${cred.credentialId} to fingerprint ${nextFp}.`
    );
  };

  const handleToggleIamMfa = (cred: IamManagedCredential) => {
    const nextMfa = !cred.mfaEnforced;
    void mutateIamCredential(
      cred,
      {
        mfaEnforced: nextMfa,
        reviewStatus: nextMfa ? 'CERTIFIED' : 'FLAGGED',
      },
      {
        eventType: nextMfa ? 'ROLE_ASSIGNMENT' : 'PERMISSION_OVERRIDE',
        severity: nextMfa ? 'INFO' : 'CRITICAL',
        previousState: `MFA Enforced: ${cred.mfaEnforced ? 'YES' : 'NO'}`,
        newState: `MFA Enforced: ${nextMfa ? 'YES (FIDO2)' : 'EXEMPT (FLAGGED)'}`,
        summary: nextMfa
          ? `Hardware FIDO2 MFA enforcement activated for ${cred.principalName}.`
          : `MFA requirement relaxed for ${cred.principalName}; credential flagged for immediate IAM review.`,
        overrideFlag: !nextMfa,
      },
      nextMfa
        ? `FIDO2 MFA enforced on ${cred.credentialId}.`
        : `MFA exempted on ${cred.credentialId} and flagged in audit trail.`
    );
  };

  const handleCertifyReview = (cred: IamManagedCredential) => {
    void mutateIamCredential(
      cred,
      { reviewStatus: 'CERTIFIED' },
      {
        eventType: 'ROLE_ASSIGNMENT',
        severity: 'INFO',
        previousState: `Access Review: ${cred.reviewStatus}`,
        newState: `Access Review: CERTIFIED by ${activeSubject.email}`,
        summary: `Periodic IAM access recertification completed for ${cred.principalName} (${cred.boundRole}).`,
      },
      `Access review certified for ${cred.principalName}.`
    );
  };

  const handleRevokeIamCred = (cred: IamManagedCredential) => {
    void mutateIamCredential(
      cred,
      {
        status: 'REVOKED',
        reviewStatus: 'FLAGGED',
        expiresAtLabel: 'Revoked (Terminal)',
      },
      {
        eventType: 'PRIVILEGE_ESCALATION',
        severity: 'CRITICAL',
        previousState: `${cred.status} · ${cred.boundRole} · ${cred.keyFingerprint}`,
        newState: 'REVOKED (Terminal Lock) · Tokens & sessions invalidated',
        summary: `Terminally revoked IAM credential ${cred.credentialId} (${cred.principalEmail}); all federated tokens invalidated.`,
      },
      `Credential ${cred.credentialId} permanently revoked.`
    );
  };

  const getPamStatusBadge = (status: PrivilegedSessionStatus) => {
    switch (status) {
      case 'ACTIVE':
        return 'bg-emerald-500/15 border-emerald-500/45 text-emerald-200';
      case 'PENDING_APPROVAL':
        return 'bg-amber-500/15 border-amber-500/45 text-amber-200';
      case 'REVOKED':
        return 'bg-rose-500/15 border-rose-500/45 text-rose-200';
      default:
        return 'bg-slate-800 border-slate-700 text-slate-400';
    }
  };

  return (
    <div className="space-y-5">
      {/* Top PAM & IAM Header + Segmented Mode Switch */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono uppercase tracking-wider text-cyan-400">
              <KeyRound className="w-3.5 h-3.5" />
              <span>Zero Standing Privilege PAM · Sovereign IAM Identity Lifecycle</span>
              {isVerifiedSignedIn && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/35 text-[10px] text-emerald-300">
                  <Cloud className="w-3 h-3" />
                  Firestore Synced
                </span>
              )}
            </div>
            <h3 className="text-base font-bold text-slate-100">
              Privileged Access Management (PAM) &amp; Enterprise IAM Governance
            </h3>
            <p className="text-xs text-slate-400">
              Orchestrate Just-In-Time (JIT) 4-Eyes break-glass elevation, Tier-0 credential vault
              rotation, FIDO2 MFA enforcement, and OIDC/SCIM identity recertification with live
              audit emission.
            </p>
          </div>

          <div className="inline-flex p-1 rounded-xl bg-slate-950 border border-slate-800 shrink-0">
            <button
              type="button"
              onClick={() => setSubTab('pam_jit')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                subTab === 'pam_jit'
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/45'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>PAM · JIT &amp; Vault</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-900 text-[10px] font-mono tabular-nums">
                {pamStats.active}/{mergedPamSessions.length}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSubTab('iam_lifecycle')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                subTab === 'iam_lifecycle'
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/45'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Fingerprint className="w-3.5 h-3.5" />
              <span>IAM · Identities &amp; MFA</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-900 text-[10px] font-mono tabular-nums">
                {iamStats.active}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSubTab('pkcs11_hsm')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                subTab === 'pkcs11_hsm'
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/45'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Key className="w-3.5 h-3.5" />
              <span>PKCS#11 · HSM-7</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-900 text-[10px] font-mono text-emerald-300 tabular-nums">
                4
              </span>
            </button>
          </div>
        </div>

        {/* Unified PAM & IAM KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-400">
              <span>Active JIT Sessions</span>
              {pamStats.active > 0 && (
                <span className="rbac-status-pulse rbac-status-pulse-emerald" />
              )}
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-emerald-300 tabular-nums">
                {pamStats.active}
              </span>
              <span className="text-[11px] font-mono text-amber-300 tabular-nums">
                ({pamStats.pending} pending 4-Eyes)
              </span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              Vaulted Tier-0 Accounts
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-cyan-300 tabular-nums">
                {pamStats.vaulted}
              </span>
              <span className="text-[11px] font-mono text-slate-400">dual-custody sealed</span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              IAM FIDO2 MFA Coverage
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span
                className={`text-xl font-bold font-mono tabular-nums ${
                  iamStats.mfaPct >= 90 ? 'text-emerald-300' : 'text-amber-300'
                }`}
              >
                {iamStats.mfaPct}%
              </span>
              <span className="text-[11px] font-mono text-slate-400">active credentials</span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              IAM Access Reviews Due
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span
                className={`text-xl font-bold font-mono tabular-nums ${
                  iamStats.reviewDue > 0 ? 'text-amber-300' : 'text-emerald-300'
                }`}
              >
                {iamStats.reviewDue}
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                {iamStats.reviewDue > 0 ? 'need recertification' : 'all certified'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Inline Status Feedback */}
      {notice && (
        <div
          className={`px-4 py-3 rounded-xl border text-xs font-mono flex items-center justify-between gap-3 ${
            notice.tone === 'emerald'
              ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
              : notice.tone === 'amber'
              ? 'bg-amber-500/10 border-amber-500/40 text-amber-200'
              : 'bg-rose-500/10 border-rose-500/40 text-rose-200'
          }`}
        >
          <span>{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-slate-400 hover:text-slate-100 cursor-pointer"
            aria-label="Dismiss PAM/IAM notice"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* =================================================================== */}
      {/* SUB-TAB 1: PAM — JIT ELEVATION & BREAK-GLASS CREDENTIAL VAULT       */}
      {/* =================================================================== */}
      {subTab === 'pam_jit' && (
        <div className="space-y-5">
          <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h4 className="text-sm font-bold text-slate-100">
                  Just-In-Time (JIT) Privileged Elevation Queue &amp; 4-Eyes Approvals
                </h4>
                <p className="text-xs text-slate-400 mt-0.5">
                  Ephemeral credentials expire automatically; every approval and revocation emits a
                  WORM governance audit event.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowJitForm((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Request JIT Elevation</span>
              </button>
            </div>

            {showJitForm && (
              <form
                onSubmit={handleRequestJitElevation}
                className="p-5 bg-slate-950/80 border-b border-slate-800 space-y-4"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-semibold uppercase tracking-wider text-cyan-300">
                    New Ephemeral PAM Elevation Request (Zero Standing Privilege)
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowJitForm(false)}
                    className="text-slate-400 hover:text-slate-100 cursor-pointer"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Target Privileged Asset
                    </label>
                    <input
                      type="text"
                      required
                      value={jitAsset}
                      onChange={(e) => setJitAsset(e.target.value)}
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Criticality Tier
                    </label>
                    <select
                      value={jitTier}
                      onChange={(e) => setJitTier(e.target.value as PrivilegedTargetTier)}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                    >
                      {TARGET_TIER_OPTIONS.map((t) => (
                        <option key={t.value} value={t.value}>
                          {t.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Vault Protocol
                    </label>
                    <select
                      value={jitProtocol}
                      onChange={(e) =>
                        setJitProtocol(
                          e.target.value as
                            | 'SSH_CERT'
                            | 'HTTPS_MTLS'
                            | 'HSM_QUORUM'
                            | 'OT_DIODE_CONSOLE'
                        )
                      }
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                    >
                      {PROTOCOL_OPTIONS.map((p) => (
                        <option key={p.value} value={p.value}>
                          {p.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">
                      Session TTL (Minutes)
                    </label>
                    <select
                      value={jitTtl}
                      onChange={(e) => setJitTtl(Number(e.target.value))}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                    >
                      <option value={15}>15 minutes (Break-Glass)</option>
                      <option value={30}>30 minutes (Standard JIT)</option>
                      <option value={60}>60 minutes (Maintenance)</option>
                      <option value={120}>120 minutes (Incident Bridge)</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Incident Ticket / Business Justification
                  </label>
                  <input
                    type="text"
                    required
                    value={jitJustification}
                    onChange={(e) => setJitJustification(e.target.value)}
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowJitForm(false)}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={isSubmittingJit}
                    className="px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                  >
                    {isSubmittingJit ? 'Issuing Request...' : 'Submit for 4-Eyes Approval'}
                  </button>
                </div>
              </form>
            )}

            <div className="p-4 grid grid-cols-1 lg:grid-cols-2 gap-3.5">
              {mergedPamSessions.map((session) => {
                const isLive = session.status === 'ACTIVE';
                const isPending = session.status === 'PENDING_APPROVAL';
                const isPersisted = privilegedSessions.some(
                  (p) => p.sessionId === session.sessionId
                );

                return (
                  <div
                    key={session.sessionId}
                    className={`rounded-xl border p-4 space-y-3 transition-all ${
                      isLive
                        ? 'bg-emerald-950/15 border-emerald-500/45 pam-session-live-ring'
                        : isPending
                        ? 'bg-amber-950/15 border-amber-500/40'
                        : 'bg-slate-950/70 border-slate-800/90 opacity-75'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${getPamStatusBadge(
                              session.status
                            )}`}
                          >
                            {isLive && (
                              <span className="rbac-status-pulse rbac-status-pulse-emerald" />
                            )}
                            {isPending && (
                              <span className="rbac-status-pulse rbac-status-pulse-amber" />
                            )}
                            <span>{session.status.replace('_', ' ')}</span>
                          </span>
                          <span className="text-[11px] font-mono text-cyan-300">
                            {session.sessionId}
                          </span>
                          {isPersisted && (
                            <span title="Persisted in Firestore" className="inline-flex">
                              <Cloud className="w-3 h-3 text-emerald-400" />
                            </span>
                          )}
                        </div>
                        <div className="text-sm font-semibold text-slate-100 mt-1 truncate">
                          {session.targetAsset}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          Requester: {session.requester} · {session.protocol}
                        </div>
                      </div>

                      <div className="text-right shrink-0 font-mono text-[11px] tabular-nums">
                        <div className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-200">
                          <Clock className="w-3 h-3 text-cyan-400" />
                          <span>{session.ttlMinutes}m TTL</span>
                        </div>
                        <div className="text-[10px] text-slate-500 mt-1">
                          {session.targetTier}
                        </div>
                      </div>
                    </div>

                    <p className="text-xs text-slate-300 leading-relaxed">
                      {session.justification}
                    </p>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[10px] font-mono">
                      <div className="text-slate-400 truncate max-w-[60%]">
                        Approver: <span className="text-slate-200">{session.approver}</span> ·{' '}
                        <span className="text-slate-500">{session.auditHash.slice(0, 22)}...</span>
                      </div>

                      <div className="flex items-center gap-1.5">
                        {isPending && (
                          <button
                            type="button"
                            onClick={() => void handleUpdatePamStatus(session, 'ACTIVE')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-emerald-200 font-semibold cursor-pointer"
                          >
                            <CheckCircle2 className="w-3 h-3" />
                            <span>4-Eyes Approve</span>
                          </button>
                        )}
                        {(isPending || isLive) && (
                          <button
                            type="button"
                            onClick={() => void handleUpdatePamStatus(session, 'REVOKED')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/45 text-rose-200 font-semibold cursor-pointer"
                          >
                            <XCircle className="w-3 h-3" />
                            <span>Revoke</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* PAM Break-Glass Credential Vault & Cryptographic Rotation */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800">
              <h4 className="text-sm font-bold text-slate-100">
                Break-Glass Tier-0 Credential Vault &amp; Automated Key Rotation
              </h4>
              <p className="text-xs text-slate-400 mt-0.5">
                Root and emergency credentials remain sealed in HSM dual custody with zero human
                knowledge and one-click cryptographic rotation.
              </p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-800/80">
              {vaultAccounts.map((acc) => (
                <div key={acc.id} className="p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-mono font-bold text-slate-100">
                      <Lock className="w-3.5 h-3.5 text-emerald-400" />
                      {acc.accountName}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-cyan-300 tabular-nums">
                      v{acc.rotations}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400">{acc.targetAsset}</div>
                  <div className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-emerald-300 truncate">
                    {acc.fingerprint}
                  </div>
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="text-[10px] font-mono text-slate-500">
                      {acc.lastRotatedLabel}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleRotateVaultAccount(acc)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-mono text-cyan-200 cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Rotate Secret</span>
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* SUB-TAB 2: IAM — IDENTITY LIFECYCLE, MFA & ACCESS RECERTIFICATION   */}
      {/* =================================================================== */}
      {subTab === 'iam_lifecycle' && (
        <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h4 className="text-sm font-bold text-slate-100">
                IAM Identity Lifecycle, Federation &amp; Hardware MFA Governance
              </h4>
              <p className="text-xs text-slate-400 mt-0.5">
                Manage FIDO2 passkeys, X.509 mTLS workload certs, OIDC/SCIM federation links, and
                periodic access reviews with terminal revocation locks.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={iamTypeFilter}
                onChange={(e) => setIamTypeFilter(e.target.value as 'ALL' | IamCredentialType)}
                aria-label="Filter IAM credentials by type"
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="ALL">All Credential Types ({mergedIamCreds.length})</option>
                <option value="FIDO2_PASSKEY">FIDO2 Passkeys</option>
                <option value="MTLS_WORKLOAD_CERT">mTLS Workload Certs</option>
                <option value="OIDC_SCIM_FEDERATION">OIDC / SCIM Federation</option>
                <option value="SERVICE_API_KEY">Service API Keys</option>
              </select>

              <button
                type="button"
                onClick={() => setShowIamForm((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Provision IAM Credential</span>
              </button>
            </div>
          </div>

          {showIamForm && (
            <form
              onSubmit={handleIssueIamCredential}
              className="p-5 bg-slate-950/80 border-b border-slate-800 space-y-4"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-semibold uppercase tracking-wider text-cyan-300">
                  Issue Managed IAM Credential or Identity Federation Binding
                </span>
                <button
                  type="button"
                  onClick={() => setShowIamForm(false)}
                  className="text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {!isAdmin && (
                <div className="px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-500/35 text-[11px] font-mono text-amber-200 flex items-center gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    IAM anti-escalation rule active: non-admin identities cannot bind new
                    credentials to SUPER_ADMIN.
                  </span>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Principal / Workload Name
                  </label>
                  <input
                    type="text"
                    required
                    value={iamName}
                    onChange={(e) => setIamName(e.target.value)}
                    placeholder="e.g., fw-telemetry-collector.svc"
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Principal Email / SPIFFE ID
                  </label>
                  <input
                    type="text"
                    required
                    value={iamEmail}
                    onChange={(e) => setIamEmail(e.target.value)}
                    placeholder="collector@aegiscore.eu"
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Credential Type
                  </label>
                  <select
                    value={iamType}
                    onChange={(e) => setIamType(e.target.value as IamCredentialType)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    {(Object.keys(IAM_CREDENTIAL_TYPE_META) as IamCredentialType[]).map((k) => (
                      <option key={k} value={k}>
                        {IAM_CREDENTIAL_TYPE_META[k].label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Bound RBAC Role
                  </label>
                  <select
                    value={iamRole}
                    onChange={(e) => setIamRole(e.target.value as RbacRoleId)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                  >
                    {ROLE_OPTIONS.map((r) => (
                      <option key={r} value={r} disabled={!isAdmin && r === 'SUPER_ADMIN'}>
                        {RBAC_ROLES[r].label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Rotation / Expiry Policy
                  </label>
                  <input
                    type="text"
                    value={iamExpiry}
                    onChange={(e) => setIamExpiry(e.target.value)}
                    className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>

                <div className="flex items-end pb-1">
                  <label className="inline-flex items-center gap-2 text-xs font-mono text-slate-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={iamMfa}
                      onChange={(e) => setIamMfa(e.target.checked)}
                      className="accent-cyan-400"
                    />
                    <span>Enforce Hardware FIDO2 MFA</span>
                  </label>
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowIamForm(false)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmittingIam}
                  className="px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                >
                  {isSubmittingIam ? 'Provisioning...' : 'Issue IAM Credential'}
                </button>
              </div>
            </form>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/75 text-[11px] font-mono uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Principal &amp; Credential</th>
                  <th className="px-4 py-3">Type / Bound Role</th>
                  <th className="px-4 py-3">Fingerprint &amp; Rotations</th>
                  <th className="px-4 py-3">MFA / Review</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Lifecycle Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredIamCreds.map((cred) => {
                  const typeMeta = IAM_CREDENTIAL_TYPE_META[cred.credentialType];
                  const isRevoked = cred.status === 'REVOKED';
                  return (
                    <tr
                      key={cred.credentialId}
                      className={`rbac-assignment-row ${
                        isRevoked ? 'opacity-55 bg-slate-950/40' : 'hover:bg-slate-800/30'
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                          <span>{cred.principalName}</span>
                          {cred.persistedInFirestore && (
                            <span title="Synced in Firestore" className="inline-flex">
                              <Cloud className="w-3 h-3 text-emerald-400" />
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          {cred.principalEmail} · {cred.credentialId}
                        </div>
                      </td>

                      <td className="px-4 py-3 space-y-1">
                        <span
                          className={`inline-block px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${typeMeta.badgeClass}`}
                        >
                          {typeMeta.shortLabel}
                        </span>
                        <div className="text-[10px] font-mono text-slate-400">
                          Role: <span className="text-slate-200">{cred.boundRole}</span>
                        </div>
                      </td>

                      <td className="px-4 py-3 font-mono text-[11px]">
                        <div className="text-cyan-300 flex items-center gap-1">
                          <Key className="w-3 h-3 shrink-0" />
                          <span>{cred.keyFingerprint}</span>
                        </div>
                        <div className="text-[10px] text-slate-400 tabular-nums mt-0.5">
                          Rotations: {cred.rotationCount} · {cred.expiresAtLabel}
                        </div>
                      </td>

                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => handleToggleIamMfa(cred)}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-mono font-semibold cursor-pointer disabled:cursor-not-allowed ${
                              cred.mfaEnforced
                                ? 'bg-emerald-500/12 border-emerald-500/40 text-emerald-300'
                                : 'bg-rose-500/15 border-rose-500/45 text-rose-200'
                            }`}
                          >
                            {cred.mfaEnforced ? (
                              <Lock className="w-2.5 h-2.5" />
                            ) : (
                              <Unlock className="w-2.5 h-2.5" />
                            )}
                            <span>{cred.mfaEnforced ? 'MFA ON' : 'NO MFA'}</span>
                          </button>

                          <span
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${
                              cred.reviewStatus === 'CERTIFIED'
                                ? 'bg-cyan-500/10 border-cyan-500/35 text-cyan-200'
                                : cred.reviewStatus === 'DUE_REVIEW'
                                ? 'bg-amber-500/15 border-amber-500/45 text-amber-200'
                                : 'bg-rose-500/15 border-rose-500/45 text-rose-200'
                            }`}
                          >
                            {cred.reviewStatus}
                          </span>
                        </div>
                      </td>

                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${
                            cred.status === 'ACTIVE'
                              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                              : cred.status === 'REVOKED'
                              ? 'bg-rose-500/15 border-rose-500/45 text-rose-200'
                              : 'bg-amber-500/15 border-amber-500/40 text-amber-200'
                          }`}
                        >
                          <span
                            className={
                              cred.status === 'ACTIVE'
                                ? 'rbac-status-pulse rbac-status-pulse-emerald'
                                : cred.status === 'REVOKED'
                                ? 'rbac-status-dot-muted'
                                : 'rbac-status-pulse rbac-status-pulse-amber'
                            }
                          />
                          <span>{cred.status}</span>
                        </span>
                      </td>

                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {!isRevoked && (
                            <>
                              <button
                                type="button"
                                onClick={() => handleRotateIamKey(cred)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-mono text-cyan-200 cursor-pointer"
                                title="Rotate key / certificate"
                              >
                                <RefreshCw className="w-3 h-3" />
                                <span>Rotate</span>
                              </button>
                              {cred.reviewStatus !== 'CERTIFIED' && (
                                <button
                                  type="button"
                                  onClick={() => handleCertifyReview(cred)}
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-[11px] font-mono text-emerald-200 cursor-pointer"
                                  title="Certify periodic IAM access review"
                                >
                                  <UserCheck className="w-3 h-3" />
                                  <span>Certify</span>
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => handleRevokeIamCred(cred)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-500/12 hover:bg-rose-500/25 border border-rose-500/40 text-[11px] font-mono text-rose-200 cursor-pointer"
                                title="Permanently revoke credential"
                              >
                                <ShieldAlert className="w-3 h-3" />
                                <span>Revoke</span>
                              </button>
                            </>
                          )}
                          {isRevoked && (
                            <span className="inline-flex items-center gap-1 text-[10px] font-mono text-slate-500">
                              <ShieldCheck className="w-3 h-3" />
                              Locked
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-TAB 3: PKCS#11 v3.0 KEY MANAGEMENT · OPEN-SOURCE HSM (NETHSM / CRYPTECH)            */}
      {/* ===================================================================== */}
      {subTab === 'pkcs11_hsm' && (
        <div className="space-y-6">
          <HsmClusterCommandPanel />
          <Pkcs11ThalesHsmConsole />
        </div>
      )}
    </div>
  );
};
