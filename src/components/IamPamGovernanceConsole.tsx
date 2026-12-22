import React, { useState, useEffect, useMemo } from 'react';
import {
  KeyRound,
  ShieldCheck,
  Users,
  Lock,
  CheckCircle2,
  XCircle,
  Clock,
  FileCheck2,
  Download,
  RefreshCw,
  UserCheck,
  AlertTriangle,
  Plus,
  Terminal,
  Globe,
  ShieldAlert,
  Fingerprint,
} from 'lucide-react';
import {
  useFirebase,
  PrivilegedTargetTier,
  PrivilegedSessionStatus,
} from '../context/FirebaseContext';
import { EnterpriseStackAndIamPamMatrix } from './EnterpriseStackAndIamPamMatrix';
import { BreakGlassPamApprovalWorkflow } from './BreakGlassPamApprovalWorkflow';

interface IamIdentityRecord {
  id: string;
  principal: string;
  type: 'HUMAN_OPERATOR' | 'NON_HUMAN_SERVICE';
  role: string;
  mfaFactor: string;
  lastKeyRotation: string;
  sodStatus: 'CLEAN' | 'REVIEW_FLAGGED';
  enclaves: string;
  complianceTags: string;
}

interface ComplianceControlRow {
  controlArea: string;
  nist: string;
  nis2: string;
  dora: string;
  pciDss: string;
  lpmAnssi: string;
  additionalStandards: string;
  status: 'ENFORCED' | 'AUDITED';
}

const INITIAL_IAM_IDENTITIES: IamIdentityRecord[] = [
  {
    id: 'ID-001',
    principal: 'ciso.director@aegiscore.eu',
    type: 'HUMAN_OPERATOR',
    role: 'L4 Executive Approver (Four-Eyes)',
    mfaFactor: 'FIDO2 YubiKey 5 FIPS + Biometric',
    lastKeyRotation: '2026-11-18',
    sodStatus: 'CLEAN',
    enclaves: 'Governance · HSM Quorum · DORA Vault',
    complianceTags: 'NIST AC-2 · DORA Art.9 · LPM OIV',
  },
  {
    id: 'ID-002',
    principal: 'lead.netops@aegiscore.eu',
    type: 'HUMAN_OPERATOR',
    role: 'L2 Kernel & Perimeter Engineer (JIT Only)',
    mfaFactor: 'FIDO2 Hardware Token (WebAuthn)',
    lastKeyRotation: '2026-11-22',
    sodStatus: 'CLEAN',
    enclaves: 'OpenBSD PF · FreeBSD IPFW · GCF/SCF Edge',
    complianceTags: 'NIST AC-6 · PCI Req.7 · NIS2 Art.21',
  },
  {
    id: 'ID-003',
    principal: 'ot.maritime.eng@aegiscore.eu',
    type: 'HUMAN_OPERATOR',
    role: 'Purdue L1/L2 & Bridge ECDIS Specialist',
    mfaFactor: 'SmartCard PIV + Offline OTP',
    lastKeyRotation: '2026-11-14',
    sodStatus: 'CLEAN',
    enclaves: 'OT Air-Lock Diode · Maritime ECDIS',
    complianceTags: 'IEC 62443-3-3 · IACS UR E26 · LPM',
  },
  {
    id: 'ID-004',
    principal: 'svc-rosenpass-pqc-rotator',
    type: 'NON_HUMAN_SERVICE',
    role: 'Automated ML-KEM-768 Tunnel Key Daemon',
    mfaFactor: 'SPIFFE/SPIRE mTLS X.509 (15m TTL)',
    lastKeyRotation: '2026-11-27 (Auto 120s)',
    sodStatus: 'CLEAN',
    enclaves: 'GCF/SCF & Transatlantic Backhaul',
    complianceTags: 'NIST SP 800-207 · FIPS 203 · DORA',
  },
  {
    id: 'ID-005',
    principal: 'svc-soar-pfctl-enforcer',
    type: 'NON_HUMAN_SERVICE',
    role: 'Scoped Firewall Table Injection Worker',
    mfaFactor: 'OpenBao Short-Lived Cert + HSM Attest',
    lastKeyRotation: '2026-11-26',
    sodStatus: 'CLEAN',
    enclaves: 'OpenBSD PF · Linux nftables XDP',
    complianceTags: 'NIS2 Art.21 · PCI Req.8 · ISO 27001',
  },
  {
    id: 'ID-006',
    principal: 'contractor.avionic.loader@partner.aero',
    type: 'HUMAN_OPERATOR',
    role: 'Third-Party ARINC 615A Maintenance (Zero Standing)',
    mfaFactor: 'FIDO2 + Mandatory Dual-Custodian Session',
    lastKeyRotation: '2026-11-25',
    sodStatus: 'REVIEW_FLAGGED',
    enclaves: 'Avionics Staging Vault (Time-Bound Only)',
    complianceTags: 'DORA Art.28 ICT 3P · DO-326A · LPM',
  },
];

interface IdentityProviderConnector {
  id: string;
  name: string;
  protocol: 'OIDC + SCIM 2.0' | 'SAML 2.0 + CAE' | 'eIDAS High OIDC' | 'SPIFFE / X.509 SVID' | 'RADIUS / SAML / FIDO2';
  sovereigntyRegion: string;
  syncedPrincipals: number;
  fido2Enforced: boolean;
  tpmDevicePosture: boolean;
  scimAutoRevoke: boolean;
  lastSyncUtc: string;
  complianceMapping: string;
}

interface SessionCommandEvent {
  offset: string;
  user: string;
  command: string;
  risk: 'NOMINAL' | 'SENSITIVE' | 'BLOCKED_BY_POLICY';
  policyNote: string;
}

const INITIAL_IDP_CONNECTORS: IdentityProviderConnector[] = [
  {
    id: 'idp-keycloak-eu',
    name: 'Keycloak Sovereign (SecNumCloud Paris)',
    protocol: 'OIDC + SCIM 2.0',
    sovereigntyRegion: 'EU-FR-PAR-01 (ANSSI Qualified)',
    syncedPrincipals: 1420,
    fido2Enforced: true,
    tpmDevicePosture: true,
    scimAutoRevoke: true,
    lastSyncUtc: '2026-12-13 09:32:10 UTC',
    complianceMapping: 'NIS2 Art.21(2)(i) · LPM OIV · SecNumCloud 6.2',
  },
  {
    id: 'idp-entra-cae',
    name: 'Microsoft Entra ID P2 (Continuous Access Eval)',
    protocol: 'SAML 2.0 + CAE',
    sovereigntyRegion: 'EU Data Boundary (Frankfurt / Dublin)',
    syncedPrincipals: 3840,
    fido2Enforced: true,
    tpmDevicePosture: true,
    scimAutoRevoke: true,
    lastSyncUtc: '2026-12-13 09:34:45 UTC',
    complianceMapping: 'DORA Art.9(4)(d) · ISO 27001 A.8.5',
  },
  {
    id: 'idp-proconnect-wallix',
    name: 'ANSSI ProConnect / WALLIX Trustelem',
    protocol: 'eIDAS High OIDC',
    sovereigntyRegion: 'FR Gov / OIV Sovereign Enclave',
    syncedPrincipals: 312,
    fido2Enforced: true,
    tpmDevicePosture: true,
    scimAutoRevoke: true,
    lastSyncUtc: '2026-12-13 09:29:04 UTC',
    complianceMapping: 'ANSSI PDIS · LPM Rule #6 · RéCyF',
  },
  {
    id: 'idp-spiffe-nhi',
    name: 'SPIFFE / SPIRE Workload Identity Plane (NHI)',
    protocol: 'SPIFFE / X.509 SVID',
    sovereigntyRegion: 'Multi-Cluster Bare-Metal & K8s',
    syncedPrincipals: 964,
    fido2Enforced: false,
    tpmDevicePosture: true,
    scimAutoRevoke: true,
    lastSyncUtc: '2026-12-13 09:35:00 UTC',
    complianceMapping: 'NIST SP 800-207 · PCI-DSS v4.0.1 Req. 8.6.1',
  },
  {
    id: 'idp-rcdevs-openotp',
    name: 'RCDevs WebADM / OpenOTP + SpanKey (rcdevs.com)',
    protocol: 'RADIUS / SAML / FIDO2',
    sovereigntyRegion: 'EU-LU / On-Premises Sovereign HA Cluster',
    syncedPrincipals: 1185,
    fido2Enforced: true,
    tpmDevicePosture: true,
    scimAutoRevoke: true,
    lastSyncUtc: '2026-12-15 04:18:22 UTC',
    complianceMapping: 'NIS2 Art.21 · DORA Art.9 · ANSSI MFA · WALLIX RADIUS Bridge',
  },
];

const SESSION_COMMAND_TRANSCRIPTS: Record<string, SessionCommandEvent[]> = {
  'PAM-SEED-01': [
    {
      offset: '00:00:04',
      user: 'lead.netops@aegiscore.eu',
      command: 'pfctl -sr | grep -E "rosenpass|ml-kem"',
      risk: 'NOMINAL',
      policyNote: 'Read-only OpenBSD PF inspection permitted under JIT change ticket.',
    },
    {
      offset: '00:01:18',
      user: 'lead.netops@aegiscore.eu',
      command: 'rosenpass-ctl status --interface wg-gcf0 --verify-pqc',
      risk: 'NOMINAL',
      policyNote: 'Verified ML-KEM-768 hybrid re-key epoch #4412 (0.34 ms overhead).',
    },
    {
      offset: '00:02:45',
      user: 'lead.netops@aegiscore.eu',
      command: 'cat /etc/rosenpass/private.sk',
      risk: 'BLOCKED_BY_POLICY',
      policyNote: 'PAM Bastion blocked private key read; HSM PKCS#11 non-exportable guard triggered.',
    },
    {
      offset: '00:03:12',
      user: 'lead.netops@aegiscore.eu',
      command: 'pfctl -t <soar_blocklist> -T show | wc -l',
      risk: 'SENSITIVE',
      policyNote: 'Audit logged to WORM Merkle ledger; Four-Eyes approver notified.',
    },
  ],
  'PAM-SEED-02': [
    {
      offset: '00:00:09',
      user: 'ot.maritime.eng@aegiscore.eu',
      command: 'diode-verify --firmware ecdis-kongsberg-v4.9.sig --alg ML-DSA-65',
      risk: 'NOMINAL',
      policyNote: 'Post-quantum firmware signature verified before air-lock staging.',
    },
    {
      offset: '00:01:02',
      user: 'ot.maritime.eng@aegiscore.eu',
      command: 'gnss-guard status --compare-imu-drift',
      risk: 'SENSITIVE',
      policyNote: 'Logged under IACS UR E26 & LPM Maritime incident response policy.',
    },
  ],
};

const DEFAULT_TRANSCRIPT: SessionCommandEvent[] = [
  {
    offset: '00:00:05',
    user: 'jit.operator@aegiscore.eu',
    command: 'aegis-bastion attest --fido2-aal3 --tpm-quote',
    risk: 'NOMINAL',
    policyNote: 'Hardware FIDO2 assertion & TPM 2.0 PCR quote sealed to session hash.',
  },
  {
    offset: '00:00:42',
    user: 'jit.operator@aegiscore.eu',
    command: 'nft list table inet aegis_sovereign_filter',
    risk: 'NOMINAL',
    policyNote: 'Read-only policy verification recorded in immutable audit stream.',
  },
  {
    offset: '00:01:19',
    user: 'jit.operator@aegiscore.eu',
    command: 'sudo -i --bypass-bastion',
    risk: 'BLOCKED_BY_POLICY',
    policyNote: 'Privileged shell escape intercepted by PAM command filter; alert sent to SOC.',
  },
];

const COMPLIANCE_MATRIX: ComplianceControlRow[] = [
  {
    controlArea: 'Zero Standing Privileges & Just-In-Time (JIT) PAM Elevation',
    nist: 'SP 800-53 AC-6(2), AC-2 · SP 800-207',
    nis2: 'Art. 21(2)(i) Access Control',
    dora: 'Art. 9(4)(c) Privileged Access',
    pciDss: 'v4.0.1 Req. 7.2.2 & 7.2.5',
    lpmAnssi: 'LPM OIV Rule #6 · SecNumCloud 6.2',
    additionalStandards: 'ISO 27001 A.8.2 · SOC 2 CC6.1',
    status: 'ENFORCED',
  },
  {
    controlArea: 'Phishing-Resistant MFA (FIDO2 / WebAuthn / PIV Hardware Keys)',
    nist: 'SP 800-63B AAL3 · IA-2(1)',
    nis2: 'Art. 21(2)(j) Continuous Auth',
    dora: 'Art. 9(4)(d) Strong Auth',
    pciDss: 'v4.0.1 Req. 8.4.2 & 8.4.3',
    lpmAnssi: 'ANSSI PDIS Admin Tier-0 Auth',
    additionalStandards: 'ISO 27001 A.8.5 · IEC 62443 SR 1.1',
    status: 'ENFORCED',
  },
  {
    controlArea: 'Four-Eyes Dual-Control Approval & Break-Glass Session Recording',
    nist: 'SP 800-53 AC-5 (SoD) · AU-2',
    nis2: 'Art. 21(2)(b) Incident Accountability',
    dora: 'Art. 11 ICT Response & Audit',
    pciDss: 'v4.0.1 Req. 10.2.2 Privileged Audit',
    lpmAnssi: 'LPM OIV Rule #9 (Admin Bastion)',
    additionalStandards: 'SOC 2 CC6.2 · ISO 27001 A.8.15',
    status: 'ENFORCED',
  },
  {
    controlArea: 'Non-Human Identity (NHI) & Ephemeral PQC Machine Certificates',
    nist: 'SP 800-53 IA-5 · FIPS 203/204',
    nis2: 'Art. 21(2)(h) Cryptography',
    dora: 'Art. 9(2) Cryptographic Controls',
    pciDss: 'v4.0.1 Req. 8.6.1 App Accounts',
    lpmAnssi: 'ANSSI PQC Transition Roadmap',
    additionalStandards: 'IEC 62443 SR 1.2 · ISO 27001 A.8.24',
    status: 'ENFORCED',
  },
  {
    controlArea: 'Immutable Cryptographic Session Hash & Regulatory Evidence Export',
    nist: 'SP 800-53 AU-9 · AU-10',
    nis2: 'Art. 23 Reporting Evidence',
    dora: 'Art. 17–19 Major ICT Reporting',
    pciDss: 'v4.0.1 Req. 10.3.4 Tamper Evidence',
    lpmAnssi: 'LPM OIV 12-Month Log Retention',
    additionalStandards: 'ISO 27001 A.8.15 · SOC 2 CC7.2',
    status: 'AUDITED',
  },
];

interface LocalPamSession {
  id: string;
  sessionId: string;
  requester: string;
  targetAsset: string;
  targetTier: PrivilegedTargetTier;
  protocol: 'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE';
  ttlMinutes: number;
  remainingSec: number;
  justification: string;
  approver: string;
  status: PrivilegedSessionStatus;
  complianceFrameworks: string[];
  auditHash: string;
  createdAtLabel: string;
  persistedInFirestore: boolean;
}

const DEFAULT_LOCAL_SESSIONS: LocalPamSession[] = [
  {
    id: 'PAM-SEED-01',
    sessionId: 'PAM-SEED-01',
    requester: 'lead.netops@aegiscore.eu',
    targetAsset: 'mia-nap-gcf-scf-border-01 (Miami NAP)',
    targetTier: 'TRANSATLANTIC_BACKHAUL',
    protocol: 'SSH_CERT',
    ttlMinutes: 30,
    remainingSec: 1420,
    justification: 'Emergency ML-KEM-768 Rosenpass re-key audit on GCF/SCF cable handoff.',
    approver: 'ciso.director@aegiscore.eu',
    status: 'ACTIVE',
    complianceFrameworks: ['NIST-800-53', 'NIS2', 'DORA', 'PCI-DSS-4.0.1', 'LPM-ANSSI'],
    auditHash: 'sha256-91e4c7f08b32a6d14e90c5b8a2f7d413',
    createdAtLabel: '2026-11-27 10:34:12 UTC',
    persistedInFirestore: false,
  },
  {
    id: 'PAM-SEED-02',
    sessionId: 'PAM-SEED-02',
    requester: 'ot.maritime.eng@aegiscore.eu',
    targetAsset: 'ecdis-bridge-kongsberg-01 (MV Nordic Sovereign)',
    targetTier: 'AERO_MARITIME_NAV',
    protocol: 'OT_DIODE_CONSOLE',
    ttlMinutes: 15,
    remainingSec: 900,
    justification: 'Verify ML-DSA-65 signed firmware rollback after GNSS spoofing alert.',
    approver: 'Awaiting Four-Eyes Approver',
    status: 'PENDING_APPROVAL',
    complianceFrameworks: ['NIST-800-53', 'NIS2', 'LPM-ANSSI', 'IEC-62443'],
    auditHash: 'sha256-5c82d1a7e4f90b316a8c2d5e7f109b44',
    createdAtLabel: '2026-11-27 10:40:05 UTC',
    persistedInFirestore: false,
  },
];

export const IamPamGovernanceConsole: React.FC = () => {
  const {
    user,
    privilegedSessions,
    requestPrivilegedSession,
    updatePrivilegedSessionStatus,
  } = useFirebase();

  const [subTab, setSubTab] = useState<
    'pam_vault' | 'iam_directory' | 'idp_federation' | 'session_audit' | 'compliance_matrix'
  >('pam_vault');
  const [identities, setIdentities] = useState<IamIdentityRecord[]>(INITIAL_IAM_IDENTITIES);
  const [idpConnectors, setIdpConnectors] = useState<IdentityProviderConnector[]>(
    INITIAL_IDP_CONNECTORS
  );
  const [selectedAuditSessionId, setSelectedAuditSessionId] = useState<string>('PAM-SEED-01');
  const [quorumSignatures, setQuorumSignatures] = useState<{
    ciso: boolean;
    socLead: boolean;
    dpoLegal: boolean;
  }>({ ciso: false, socLead: false, dpoLegal: false });
  const [newPrincipalEmail, setNewPrincipalEmail] = useState('');
  const [newPrincipalType, setNewPrincipalType] = useState<
    'HUMAN_OPERATOR' | 'NON_HUMAN_SERVICE'
  >('HUMAN_OPERATOR');
  const [newPrincipalRole, setNewPrincipalRole] = useState('L2 SOC Responder (JIT Scoped)');
  const [localSessions, setLocalSessions] = useState<LocalPamSession[]>(DEFAULT_LOCAL_SESSIONS);
  const [banner, setBanner] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // New JIT PAM Request form
  const [targetAsset, setTargetAsset] = useState('obsd-gw-paris-secnum-01');
  const [targetTier, setTargetTier] = useState<PrivilegedTargetTier>('TIER0_FIREWALL_KERNEL');
  const [protocol, setProtocol] = useState<'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE'>('SSH_CERT');
  const [ttlMinutes, setTtlMinutes] = useState(30);
  const [justification, setJustification] = useState(
    'Scheduled PQC key rotation verification and OpenBSD PF rule attestation (DORA/LPM change window).'
  );

  // Countdown tick for active JIT sessions
  useEffect(() => {
    const id = setInterval(() => {
      setLocalSessions((prev) =>
        prev.map((s) => {
          if (s.status !== 'ACTIVE') return s;
          if (s.remainingSec <= 1) {
            return { ...s, remainingSec: 0, status: 'EXPIRED' };
          }
          return { ...s, remainingSec: s.remainingSec - 1 };
        })
      );
    }, 1000);
    return () => clearInterval(id);
  }, []);

  const mergedSessions = useMemo<LocalPamSession[]>(() => {
    const fromFs: LocalPamSession[] = privilegedSessions.map((ps) => ({
      id: ps.id,
      sessionId: ps.sessionId,
      requester: ps.requester,
      targetAsset: ps.targetAsset,
      targetTier: ps.targetTier,
      protocol: ps.protocol,
      ttlMinutes: ps.ttlMinutes,
      remainingSec: ps.status === 'ACTIVE' ? ps.ttlMinutes * 60 : 0,
      justification: ps.justification,
      approver: ps.approver,
      status: ps.status,
      complianceFrameworks: ps.complianceFrameworks,
      auditHash: ps.auditHash,
      createdAtLabel: ps.createdAtLabel,
      persistedInFirestore: true,
    }));
    return [...fromFs, ...localSessions];
  }, [privilegedSessions, localSessions]);

  const computeAuditHash = async (raw: string) => {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
    const hex = Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    return `sha256-${hex.slice(0, 32)}`;
  };

  const handleRequestJitSession = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetAsset.trim() || !justification.trim()) return;
    setIsSubmitting(true);
    try {
      const requester = user?.email || 'soc.operator@aegiscore.eu';
      const frameworks = ['NIST-800-53', 'NIS2', 'DORA', 'PCI-DSS-4.0.1', 'LPM-ANSSI', 'ISO-27001'];
      const auditHash = await computeAuditHash(
        `${requester}|${targetAsset}|${targetTier}|${ttlMinutes}|${Date.now()}`
      );

      if (user && user.emailVerified) {
        const createdId = await requestPrivilegedSession({
          requester,
          targetAsset: targetAsset.trim(),
          targetTier,
          protocol,
          ttlMinutes,
          justification: justification.trim(),
          complianceFrameworks: frameworks,
          auditHash,
        });
        setBanner(
          `PAM JIT request ${createdId} saved to Firestore. Awaiting Four-Eyes approval before ephemeral certificate issuance.`
        );
      } else {
        const localId = `PAM-${Date.now().toString().slice(-6)}`;
        setLocalSessions((prev) => [
          {
            id: localId,
            sessionId: localId,
            requester,
            targetAsset: targetAsset.trim(),
            targetTier,
            protocol,
            ttlMinutes,
            remainingSec: ttlMinutes * 60,
            justification: justification.trim(),
            approver: 'Awaiting Four-Eyes Approver',
            status: 'PENDING_APPROVAL',
            complianceFrameworks: frameworks,
            auditHash,
            createdAtLabel: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
            persistedInFirestore: false,
          },
          ...prev,
        ]);
        setBanner(
          `PAM JIT request ${localId} staged locally (sign in with verified Google account to persist in Firestore).`
        );
      }
    } catch (err) {
      setBanner(err instanceof Error ? err.message : 'Unable to submit PAM JIT request.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSessionTransition = async (
    session: LocalPamSession,
    nextStatus: 'ACTIVE' | 'REVOKED'
  ) => {
    const approverName = user?.email || 'ciso.approver@aegiscore.eu';
    if (session.persistedInFirestore && user?.emailVerified) {
      try {
        await updatePrivilegedSessionStatus(
          session.sessionId,
          nextStatus,
          nextStatus === 'ACTIVE' ? approverName : undefined
        );
        setBanner(
          nextStatus === 'ACTIVE'
            ? `Four-Eyes approval recorded in Firestore for ${session.sessionId}. Ephemeral ${session.protocol} certificate issued (${session.ttlMinutes}m TTL).`
            : `Session ${session.sessionId} revoked in Firestore. Privileged certificate invalidated immediately.`
        );
      } catch (err) {
        setBanner(err instanceof Error ? err.message : 'Failed to update PAM session in Firestore.');
      }
    } else {
      setLocalSessions((prev) =>
        prev.map((s) =>
          s.id === session.id
            ? {
                ...s,
                status: nextStatus,
                approver: nextStatus === 'ACTIVE' ? approverName : s.approver,
                remainingSec: nextStatus === 'REVOKED' ? 0 : s.remainingSec,
              }
            : s
        )
      );
      setBanner(
        nextStatus === 'ACTIVE'
          ? `Four-Eyes approval granted for ${session.sessionId}. Time-bound ${session.protocol} session active.`
          : `Session ${session.sessionId} killed. SSH/mTLS token revoked across border gateways.`
      );
    }
  };

  const handleRotateIdentityKey = (id: string) => {
    const today = new Date().toISOString().slice(0, 10);
    setIdentities((prev) =>
      prev.map((item) =>
        item.id === id
          ? { ...item, lastKeyRotation: `${today} (Rotated)`, sodStatus: 'CLEAN' }
          : item
      )
    );
    setBanner(`Identity ${id}: Credentials / FIDO2 assertion rotated and Separation of Duties re-validated.`);
  };

  const handleProvisionIdentity = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newPrincipalEmail.trim();
    if (cleaned.length < 3) return;
    const nextId = `ID-${String(identities.length + 1).padStart(3, '0')}`;
    const today = new Date().toISOString().slice(0, 10);
    setIdentities((prev) => [
      {
        id: nextId,
        principal: cleaned,
        type: newPrincipalType,
        role: newPrincipalRole.trim() || 'Scoped Operator (JIT Only)',
        mfaFactor:
          newPrincipalType === 'HUMAN_OPERATOR'
            ? 'FIDO2 Hardware Key (AAL3) + OIDC'
            : 'SPIFFE X.509 SVID (15m Auto-Rotate)',
        lastKeyRotation: `${today} (Provisioned)`,
        sodStatus: 'CLEAN',
        enclaves: 'Zero-Standing JIT Perimeter',
        complianceTags: 'NIST AC-6 · NIS2 Art.21 · DORA Art.9',
      },
      ...prev,
    ]);
    setNewPrincipalEmail('');
    setBanner(
      `Provisioned ${newPrincipalType === 'HUMAN_OPERATOR' ? 'Human IAM Principal' : 'Non-Human Workload Identity'} ${cleaned} with zero standing privileges.`
    );
  };

  const handleToggleIdpControl = (
    idpId: string,
    field: 'fido2Enforced' | 'tpmDevicePosture' | 'scimAutoRevoke'
  ) => {
    setIdpConnectors((prev) =>
      prev.map((idp) => (idp.id === idpId ? { ...idp, [field]: !idp[field] } : idp))
    );
    setBanner(`Updated Conditional Access enforcement flag (${field}) for IdP connector ${idpId}.`);
  };

  const handleTriggerScimSync = (idpId: string) => {
    const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setIdpConnectors((prev) =>
      prev.map((idp) => (idp.id === idpId ? { ...idp, lastSyncUtc: stamp } : idp))
    );
    setBanner(
      `SCIM 2.0 delta sync & OIDC signing-key validation completed for ${idpId} at ${stamp}.`
    );
  };

  const quorumCount =
    Number(quorumSignatures.ciso) +
    Number(quorumSignatures.socLead) +
    Number(quorumSignatures.dpoLegal);

  const handleActivateBreakGlassQuorum = async () => {
    if (quorumCount < 2) {
      setBanner('Break-Glass HSM Quorum requires at least 2 of 3 hardware-custodian approvals.');
      return;
    }
    const auditHash = await computeAuditHash(`BREAKGLASS|${quorumCount}|${Date.now()}`);
    const bgId = `PAM-BG-${Date.now().toString().slice(-4)}`;
    setLocalSessions((prev) => [
      {
        id: bgId,
        sessionId: bgId,
        requester: user?.email || 'ciso.emergency@aegiscore.eu',
        targetAsset: 'hsm-thales-luna-root-paris-01 (Emergency Break-Glass)',
        targetTier: 'HSM_KMS_ROOT',
        protocol: 'HSM_QUORUM',
        ttlMinutes: 15,
        remainingSec: 900,
        justification: `M-of-N (${quorumCount}/3) Sovereign Emergency Break-Glass Quorum sealed for geopolitical containment.`,
        approver: 'Quorum 2/3 Sealed (CISO + Co-Custodian)',
        status: 'ACTIVE',
        complianceFrameworks: ['NIST-800-53', 'NIS2', 'DORA', 'LPM-ANSSI'],
        auditHash,
        createdAtLabel: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
        persistedInFirestore: false,
      },
      ...prev,
    ]);
    setSelectedAuditSessionId(bgId);
    setQuorumSignatures({ ciso: false, socLead: false, dpoLegal: false });
    setBanner(
      `Emergency Break-Glass session ${bgId} issued under ${quorumCount}-of-3 HSM Quorum (15m auto-revoke).`
    );
  };

  const handleExportCompliancePack = () => {
    const pack = {
      generatedAtUtc: new Date().toISOString(),
      platform: 'AegisCore XDR IAM & PAM Governance',
      coveredFrameworks: [
        'NIST SP 800-53 Rev.5 & SP 800-207 (Zero Trust)',
        'EU NIS2 Directive (Art. 21 & 23)',
        'EU DORA Regulation 2022/2554 (Art. 9, 11, 17, 28)',
        'PCI-DSS v4.0.1 (Req. 7, 8, 10)',
        'French LPM (Loi de Programmation Militaire — OIV / ANSSI PDIS & SecNumCloud)',
        'ISO/IEC 27001:2022',
        'IEC 62443-3-3 (Industrial OT / Maritime)',
        'SOC 2 Type II',
      ],
      iamPrincipals: identities,
      privilegedJitSessions: mergedSessions,
      controlMatrix: COMPLIANCE_MATRIX,
    };
    const blob = new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-iam-pam-compliance-pack-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const formatCountdown = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  };

  return (
    <div className="space-y-5 font-sans">
      {/* Top Governance Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-2.5">
            <div className="p-2 rounded-lg bg-emerald-950/70 border border-emerald-800/80 text-emerald-400 shrink-0">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-100">
                Enterprise IAM &amp; Privileged Access Management (PAM) Governance
              </h2>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Zero Standing Privileges · FIDO2 AAL3 · Four-Eyes JIT Break-Glass · NIST · NIS2 · DORA · PCI-DSS v4.0.1 · LPM (ANSSI) · ISO 27001 · IEC 62443 · SOC 2
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={handleExportCompliancePack}
            className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-mono font-bold text-xs flex items-center gap-1.5 transition-colors self-start lg:self-auto"
          >
            <Download className="w-4 h-4" />
            <span>Export Compliance Audit Pack</span>
          </button>
        </div>

        {/* Summary KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mt-4 font-mono">
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Standing Root Accounts</span>
            <div className="text-xl font-bold text-emerald-400 mt-0.5 tabular-nums">0 Permanent</div>
            <span className="text-[11px] text-slate-400">100% JIT Ephemeral Elevation</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Hardware MFA (FIDO2/PIV)</span>
            <div className="text-xl font-bold text-cyan-300 mt-0.5 tabular-nums">100% Enforced</div>
            <span className="text-[11px] text-slate-400">NIST SP 800-63B AAL3</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Active PAM JIT Sessions</span>
            <div className="text-xl font-bold text-amber-300 mt-0.5 tabular-nums">
              {mergedSessions.filter((s) => s.status === 'ACTIVE').length} Active ·{' '}
              {mergedSessions.filter((s) => s.status === 'PENDING_APPROVAL').length} Pending
            </div>
            <span className="text-[11px] text-slate-400">Firestore-backed Audit Trail</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Frameworks Mapped</span>
            <div className="text-xl font-bold text-slate-100 mt-0.5 tabular-nums">8 Frameworks</div>
            <span className="text-[11px] text-slate-400">NIST · NIS2 · DORA · PCI · LPM</span>
          </div>
        </div>

        {banner && (
          <div className="mt-3 px-3.5 py-2 rounded-lg bg-slate-950 border border-emerald-800/70 text-emerald-200 text-xs font-mono flex items-center justify-between gap-2">
            <span>{banner}</span>
            <button
              type="button"
              onClick={() => setBanner(null)}
              className="text-slate-400 hover:text-slate-200 text-[11px]"
            >
              Dismiss
            </button>
          </div>
        )}
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
        <button
          type="button"
          onClick={() => setSubTab('pam_vault')}
          className={`px-3 py-1.5 rounded-lg border flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
            subTab === 'pam_vault'
              ? 'bg-emerald-950/80 border-emerald-700 text-emerald-200 font-bold'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Lock className="w-3.5 h-3.5" />
          <span>PAM JIT Vault ({mergedSessions.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab('session_audit')}
          className={`px-3 py-1.5 rounded-lg border flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
            subTab === 'session_audit'
              ? 'bg-amber-950/80 border-amber-700 text-amber-200 font-bold'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          <span>Session Transcripts &amp; HSM Quorum</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab('idp_federation')}
          className={`px-3 py-1.5 rounded-lg border flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
            subTab === 'idp_federation'
              ? 'bg-indigo-950/80 border-indigo-700 text-indigo-200 font-bold'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Globe className="w-3.5 h-3.5" />
          <span>IdP Federation &amp; SCIM ({idpConnectors.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab('iam_directory')}
          className={`px-3 py-1.5 rounded-lg border flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
            subTab === 'iam_directory'
              ? 'bg-cyan-950/80 border-cyan-700 text-cyan-200 font-bold'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Users className="w-3.5 h-3.5" />
          <span>IAM Principals &amp; NHI ({identities.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab('compliance_matrix')}
          className={`px-3 py-1.5 rounded-lg border flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
            subTab === 'compliance_matrix'
              ? 'bg-sky-950/80 border-sky-700 text-sky-200 font-bold'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <FileCheck2 className="w-3.5 h-3.5" />
          <span>Compliance Matrix (8 Frameworks)</span>
        </button>
      </div>

      {/* SUB-TAB 1: PAM JIT Vault & Break-Glass Sessions */}
      {subTab === 'pam_vault' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Request JIT Session Form */}
          <form
            onSubmit={handleRequestJitSession}
            className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 text-xs font-mono"
          >
            <div className="font-bold text-slate-100 flex items-center gap-2 pb-2 border-b border-slate-800">
              <Plus className="w-4 h-4 text-emerald-400" />
              <span>REQUEST JUST-IN-TIME (JIT) ELEVATION</span>
            </div>

            <div>
              <label className="text-[10px] uppercase text-slate-400 block mb-1">Target Critical Asset</label>
              <input
                type="text"
                value={targetAsset}
                onChange={(e) => setTargetAsset(e.target.value)}
                required
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 focus:outline-none focus:border-emerald-600"
              />
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="text-[10px] uppercase text-slate-400 block mb-1">Enclave Tier</label>
                <select
                  value={targetTier}
                  onChange={(e) => setTargetTier(e.target.value as PrivilegedTargetTier)}
                  className="w-full px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200"
                >
                  <option value="TIER0_FIREWALL_KERNEL">Tier-0 Firewall / Kernel</option>
                  <option value="TRANSATLANTIC_BACKHAUL">GCF/SCF &amp; NAP Backhaul</option>
                  <option value="HSM_KMS_ROOT">FIPS 140-3 HSM Root</option>
                  <option value="OT_SCADA_DIODE">Purdue L1/L2 OT Diode</option>
                  <option value="AERO_MARITIME_NAV">Aero-Maritime Nav/FMS</option>
                </select>
              </div>
              <div>
                <label className="text-[10px] uppercase text-slate-400 block mb-1">Access Protocol</label>
                <select
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value as typeof protocol)}
                  className="w-full px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200"
                >
                  <option value="SSH_CERT">Ephemeral SSH Cert</option>
                  <option value="HTTPS_MTLS">mTLS Admin Bastion</option>
                  <option value="HSM_QUORUM">HSM M-of-N Quorum</option>
                  <option value="OT_DIODE_CONSOLE">OT Diode Air-Lock</option>
                </select>
              </div>
            </div>

            <div>
              <label className="text-[10px] uppercase text-slate-400 block mb-1">Time-To-Live (Auto-Revoke)</label>
              <div className="grid grid-cols-3 gap-2">
                {[15, 30, 60].map((mins) => (
                  <button
                    key={mins}
                    type="button"
                    onClick={() => setTtlMinutes(mins)}
                    className={`py-1.5 rounded-lg border text-center transition-colors ${
                      ttlMinutes === mins
                        ? 'bg-emerald-950 border-emerald-600 text-emerald-300 font-bold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {mins} min
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="text-[10px] uppercase text-slate-400 block mb-1">Change Ticket / Business Justification</label>
              <textarea
                rows={3}
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                required
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 font-sans text-xs focus:outline-none focus:border-emerald-600"
              />
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold transition-colors"
            >
              {isSubmitting ? 'Sealing Request...' : 'Submit Four-Eyes PAM Request'}
            </button>

            <div className="text-[10px] text-slate-500 leading-relaxed">
              {user?.emailVerified
                ? `Signed in as ${user.email} — requests persist in Firestore /privilegedSessions with SHA-256 session seals.`
                : 'Sign in with a verified Google account in the top bar to persist PAM audit trails to Firestore.'}
            </div>
          </form>

          {/* Active & Pending PAM Sessions Table */}
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs font-mono">
              <span className="font-bold text-slate-100">PRIVILEGED SESSION LEDGER &amp; LIVE KILL SWITCH</span>
              <span className="text-slate-400">Dual-Control · Auto-TTL · Cryptographic Seal</span>
            </div>

            <div className="space-y-2.5">
              {mergedSessions.map((sess) => (
                <div
                  key={sess.id}
                  className="p-3.5 rounded-lg bg-slate-950/80 border border-slate-800 space-y-2 text-xs font-mono"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-slate-100">{sess.sessionId}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-cyan-300">{sess.targetAsset}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-slate-400">{sess.protocol}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      {sess.status === 'ACTIVE' && (
                        <span className="text-emerald-400 font-bold tabular-nums flex items-center gap-1">
                          <Clock className="w-3.5 h-3.5" /> ACTIVE ({formatCountdown(sess.remainingSec)})
                        </span>
                      )}
                      {sess.status === 'PENDING_APPROVAL' && (
                        <span className="text-amber-400 font-bold flex items-center gap-1">
                          <AlertTriangle className="w-3.5 h-3.5" /> PENDING FOUR-EYES
                        </span>
                      )}
                      {sess.status === 'REVOKED' && (
                        <span className="text-rose-400 font-bold flex items-center gap-1">
                          <XCircle className="w-3.5 h-3.5" /> REVOKED
                        </span>
                      )}
                      {sess.status === 'EXPIRED' && (
                        <span className="text-slate-500 font-bold">EXPIRED</span>
                      )}
                    </div>
                  </div>

                  <p className="text-slate-300 font-sans text-xs">{sess.justification}</p>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] text-slate-400">
                    <div>
                      Requester: <strong className="text-slate-200">{sess.requester}</strong> · Approver:{' '}
                      <strong className="text-slate-200">{sess.approver}</strong> · Seal:{' '}
                      <span className="text-slate-500">{sess.auditHash.slice(0, 18)}…</span>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedAuditSessionId(sess.sessionId);
                          setSubTab('session_audit');
                        }}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 font-semibold text-[11px] flex items-center gap-1 transition-colors cursor-pointer"
                      >
                        <Terminal className="w-3 h-3" />
                        <span>Inspect Transcript</span>
                      </button>
                      {sess.status === 'PENDING_APPROVAL' && (
                        <button
                          type="button"
                          onClick={() => void handleSessionTransition(sess, 'ACTIVE')}
                          className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-[11px] flex items-center gap-1 transition-colors cursor-pointer"
                        >
                          <UserCheck className="w-3 h-3" />
                          <span>Approve (Four-Eyes)</span>
                        </button>
                      )}
                      {(sess.status === 'ACTIVE' || sess.status === 'PENDING_APPROVAL') && (
                        <button
                          type="button"
                          onClick={() => void handleSessionTransition(sess, 'REVOKED')}
                          className="px-2.5 py-1 rounded bg-rose-950 hover:bg-rose-900 border border-rose-700 text-rose-200 font-semibold text-[11px] flex items-center gap-1 transition-colors cursor-pointer"
                        >
                          <XCircle className="w-3 h-3" />
                          <span>Revoke / Kill</span>
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 2: Privileged Session Recording Transcript & Break-Glass 2-of-3 HSM Quorum */}
      {subTab === 'session_audit' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left: Command Audit Playback */}
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono">
                <Terminal className="w-4 h-4 text-amber-400" />
                <span className="font-bold text-slate-100">
                  Privileged Bastion Session Recording &amp; Command Audit Log
                </span>
              </div>
              <select
                aria-label="Select PAM session recording"
                value={selectedAuditSessionId}
                onChange={(e) => setSelectedAuditSessionId(e.target.value)}
                className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-cyan-300"
              >
                {mergedSessions.map((s) => (
                  <option key={s.id} value={s.sessionId}>
                    {s.sessionId} · {s.targetAsset.slice(0, 32)} ({s.status})
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-2.5 font-mono text-xs">
              {(SESSION_COMMAND_TRANSCRIPTS[selectedAuditSessionId] || DEFAULT_TRANSCRIPT).map(
                (evt, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="text-slate-400 tabular-nums">
                        +{evt.offset} · {evt.user}
                      </span>
                      <span
                        className={`font-bold ${
                          evt.risk === 'BLOCKED_BY_POLICY'
                            ? 'text-rose-400'
                            : evt.risk === 'SENSITIVE'
                              ? 'text-amber-400'
                              : 'text-emerald-400'
                        }`}
                      >
                        {evt.risk}
                      </span>
                    </div>
                    <div className="text-cyan-200 bg-slate-900/90 px-2.5 py-1.5 rounded border border-slate-800/80 overflow-x-auto">
                      $ {evt.command}
                    </div>
                    <div className="text-[11px] font-sans text-slate-400">{evt.policyNote}</div>
                  </div>
                )
              )}
            </div>
          </div>

          {/* Right: Break-Glass 2-of-3 HSM Custodian Quorum */}
          <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="space-y-1 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-amber-300">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>Break-Glass M-of-N HSM Quorum (2-of-3)</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Emergency root recovery for air-gapped Tier-0 HSMs during geopolitical disruption requires at least two independent FIDO2 hardware custodians.
              </p>
            </div>

            <div className="space-y-2.5 text-xs font-mono">
              {[
                { key: 'ciso' as const, label: 'Custodian 1 · CISO / RSSI (YubiKey FIPS #01)' },
                { key: 'socLead' as const, label: 'Custodian 2 · Lead SOC Commander (PIV #04)' },
                { key: 'dpoLegal' as const, label: 'Custodian 3 · Legal / DORA Officer (HSM #07)' },
              ].map((cust) => {
                const signed = quorumSignatures[cust.key];
                return (
                  <button
                    key={cust.key}
                    type="button"
                    onClick={() =>
                      setQuorumSignatures((prev) => ({ ...prev, [cust.key]: !prev[cust.key] }))
                    }
                    className={`w-full p-3 rounded-lg border text-left flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                      signed
                        ? 'bg-emerald-950/50 border-emerald-700 text-emerald-200'
                        : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <span className="truncate">{cust.label}</span>
                    <span className="shrink-0 font-bold">
                      {signed ? 'SIGNED' : 'TAP TO SIGN'}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="pt-2 space-y-2.5">
              <div className="flex items-center justify-between text-xs font-mono tabular-nums">
                <span className="text-slate-400">Quorum Threshold</span>
                <span className={quorumCount >= 2 ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                  {quorumCount} / 3 Custodians Signed
                </span>
              </div>
              <button
                type="button"
                onClick={() => void handleActivateBreakGlassQuorum()}
                disabled={quorumCount < 2}
                className="w-full py-2.5 rounded-lg bg-amber-400 hover:bg-amber-300 disabled:opacity-40 text-slate-950 text-xs font-mono font-bold transition-colors cursor-pointer"
              >
                Issue 15m Break-Glass HSM Session
              </button>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: Sovereign Identity Federation (IdP), OIDC/SAML & SCIM 2.0 Conditional Access */}
      {subTab === 'idp_federation' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2 text-xs font-mono">
              <Fingerprint className="w-4 h-4 text-indigo-400" />
              <span className="font-bold text-slate-100">
                Identity Federation (OIDC / SAML 2.0 / SCIM 2.0) &amp; Conditional Access Enforcement
              </span>
            </div>
            <span className="text-xs font-mono text-slate-400 tabular-nums">
              {idpConnectors.reduce((acc, c) => acc + c.syncedPrincipals, 0).toLocaleString()} Federated Identities
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {idpConnectors.map((idp) => (
              <div
                key={idp.id}
                className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-3 text-xs"
              >
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="font-bold text-slate-100 text-sm">{idp.name}</div>
                    <div className="font-mono text-[11px] text-cyan-300 mt-0.5">
                      {idp.protocol} · {idp.sovereigntyRegion}
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums shrink-0">
                    <div className="text-emerald-400 font-bold">
                      {idp.syncedPrincipals.toLocaleString()} identities
                    </div>
                    <div className="text-[10px] text-slate-500">{idp.lastSyncUtc}</div>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                  <button
                    type="button"
                    onClick={() => handleToggleIdpControl(idp.id, 'fido2Enforced')}
                    className={`px-2 py-1.5 rounded border text-center transition-colors cursor-pointer ${
                      idp.fido2Enforced
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}
                  >
                    FIDO2: {idp.fido2Enforced ? 'ON' : 'OFF'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleToggleIdpControl(idp.id, 'tpmDevicePosture')}
                    className={`px-2 py-1.5 rounded border text-center transition-colors cursor-pointer ${
                      idp.tpmDevicePosture
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}
                  >
                    TPM 2.0: {idp.tpmDevicePosture ? 'ON' : 'OFF'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleToggleIdpControl(idp.id, 'scimAutoRevoke')}
                    className={`px-2 py-1.5 rounded border text-center transition-colors cursor-pointer ${
                      idp.scimAutoRevoke
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}
                  >
                    SCIM Revoke: {idp.scimAutoRevoke ? 'ON' : 'OFF'}
                  </button>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono">
                  <span className="text-slate-400">{idp.complianceMapping}</span>
                  <button
                    type="button"
                    onClick={() => handleTriggerScimSync(idp.id)}
                    className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
                  >
                    <RefreshCw className="w-3 h-3" />
                    <span>Sync SCIM Now</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUB-TAB 4: IAM Directory, RBAC/ABAC, NHI & Live Provisioning */}
      {subTab === 'iam_directory' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5 overflow-x-auto">
          <form
            onSubmit={handleProvisionIdentity}
            className="grid grid-cols-1 md:grid-cols-12 gap-3 pb-4 border-b border-slate-800 text-xs font-mono items-end"
          >
            <div className="md:col-span-4 space-y-1">
              <label htmlFor="iam-new-principal" className="text-[11px] text-slate-400 block">
                Provision New IAM Principal / Service Account
              </label>
              <input
                id="iam-new-principal"
                type="text"
                value={newPrincipalEmail}
                onChange={(e) => setNewPrincipalEmail(e.target.value)}
                placeholder="analyst.dfir@aegiscore.eu or svc-k8s-vault"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-3 space-y-1">
              <label htmlFor="iam-new-type" className="text-[11px] text-slate-400 block">
                Identity Class
              </label>
              <select
                id="iam-new-type"
                value={newPrincipalType}
                onChange={(e) =>
                  setNewPrincipalType(e.target.value as 'HUMAN_OPERATOR' | 'NON_HUMAN_SERVICE')
                }
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
              >
                <option value="HUMAN_OPERATOR">Human Operator (FIDO2)</option>
                <option value="NON_HUMAN_SERVICE">Non-Human Service (NHI)</option>
              </select>
            </div>
            <div className="md:col-span-3 space-y-1">
              <label htmlFor="iam-new-role" className="text-[11px] text-slate-400 block">
                Least-Privilege Role Scope
              </label>
              <input
                id="iam-new-role"
                type="text"
                value={newPrincipalRole}
                onChange={(e) => setNewPrincipalRole(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-2">
              <button
                type="submit"
                className="w-full py-2 px-3 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold whitespace-nowrap cursor-pointer"
              >
                + Provision
              </button>
            </div>
          </form>

          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                <th className="py-2.5 pr-3">Principal &amp; Type</th>
                <th className="py-2.5 px-3">Scoped Role &amp; Enclaves</th>
                <th className="py-2.5 px-3">Strong MFA / Credential</th>
                <th className="py-2.5 px-3">SoD &amp; Rotation</th>
                <th className="py-2.5 pl-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {identities.map((idRec) => (
                <tr key={idRec.id} className="hover:bg-slate-950/60 transition-colors">
                  <td className="py-3 pr-3 align-top">
                    <div className="font-bold text-slate-100">{idRec.principal}</div>
                    <div className="text-[10px] text-cyan-300 mt-0.5">
                      {idRec.type === 'HUMAN_OPERATOR' ? 'Human Identity (OIDC/FIDO2)' : 'Non-Human Service Account (NHI)'}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top">
                    <div className="text-slate-200">{idRec.role}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{idRec.enclaves}</div>
                    <div className="text-[10px] text-slate-500 mt-0.5">{idRec.complianceTags}</div>
                  </td>
                  <td className="py-3 px-3 align-top text-emerald-300">{idRec.mfaFactor}</td>
                  <td className="py-3 px-3 align-top">
                    <div className={idRec.sodStatus === 'CLEAN' ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                      {idRec.sodStatus === 'CLEAN' ? 'SoD VERIFIED' : '3P REVIEW REQUIRED'}
                    </div>
                    <div className="text-[10px] text-slate-400 mt-0.5">Rotated: {idRec.lastKeyRotation}</div>
                  </td>
                  <td className="py-3 pl-3 align-top text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => handleRotateIdentityKey(idRec.id)}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] inline-flex items-center gap-1 transition-colors cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3 text-cyan-400" />
                      <span>{idRec.sodStatus === 'REVIEW_FLAGGED' ? 'Remediate SoD & Rotate' : 'Rotate Key'}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* SUB-TAB 3: Full Regulatory Compliance Control Matrix */}
      {subTab === 'compliance_matrix' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 overflow-x-auto">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800 text-xs font-mono">
            <span className="font-bold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>MULTI-REGULATORY IAM &amp; PAM CONTROL TRACEABILITY MATRIX</span>
            </span>
            <span className="text-slate-400">NIST · NIS2 · DORA · PCI-DSS v4.0.1 · French LPM / ANSSI · ISO 27001 · IEC 62443 · SOC 2</span>
          </div>

          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                <th className="py-2.5 pr-3">IAM / PAM Control</th>
                <th className="py-2.5 px-2.5">NIST</th>
                <th className="py-2.5 px-2.5">NIS2</th>
                <th className="py-2.5 px-2.5">DORA</th>
                <th className="py-2.5 px-2.5">PCI-DSS</th>
                <th className="py-2.5 px-2.5">LPM / ANSSI</th>
                <th className="py-2.5 px-2.5">ISO / IEC / SOC 2</th>
                <th className="py-2.5 pl-2.5 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {COMPLIANCE_MATRIX.map((row) => (
                <tr key={row.controlArea} className="hover:bg-slate-950/60 transition-colors">
                  <td className="py-3 pr-3 font-sans font-semibold text-slate-100 max-w-[220px]">
                    {row.controlArea}
                  </td>
                  <td className="py-3 px-2.5 text-cyan-300">{row.nist}</td>
                  <td className="py-3 px-2.5 text-sky-300">{row.nis2}</td>
                  <td className="py-3 px-2.5 text-emerald-300">{row.dora}</td>
                  <td className="py-3 px-2.5 text-amber-300">{row.pciDss}</td>
                  <td className="py-3 px-2.5 text-purple-300">{row.lpmAnssi}</td>
                  <td className="py-3 px-2.5 text-slate-300">{row.additionalStandards}</td>
                  <td className="py-3 pl-2.5 text-right whitespace-nowrap">
                    <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                      <CheckCircle2 className="w-3.5 h-3.5" /> {row.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Two-Person Break-Glass PAM Approval Workflow (RCDevs OpenOTP/FIDO2 + WALLIX/Teleport -> CISO Assistant) */}
      <BreakGlassPamApprovalWorkflow />

      {/* Enterprise PAM/IAM Recommendations (WALLIX, RCDevs, Systancia, Teleport, CyberArk, Netcool & CISO Assistant) */}
      <EnterpriseStackAndIamPamMatrix />
    </div>
  );
};
