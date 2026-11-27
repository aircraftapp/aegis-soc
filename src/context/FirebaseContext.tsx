import React, { createContext, useContext, useEffect, useState, useCallback } from 'react';
import {
  User,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
} from 'firebase/auth';
import {
  doc,
  getDoc,
  setDoc,
  updateDoc,
  collection,
  query,
  where,
  onSnapshot,
  serverTimestamp,
} from 'firebase/firestore';
import {
  auth,
  db,
  googleProvider,
  OperationType,
  handleFirestoreError,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import { LanguageCode } from '../i18n/translations';

export interface SavedSocConfiguration {
  preferredLanguage: LanguageCode;
  carbonAwareEnabled: boolean;
  defaultCarbonTargetPct: number;
  autonomousSoarMode: boolean;
}

export interface PersistedPartnerInquiry {
  id: string;
  ownerId: string;
  organization: string;
  contactEmail: string;
  inquiryType: 'INVESTOR_DATA_ROOM' | 'DESIGN_PARTNER_PILOT';
  fleetScale: string;
  primaryStack: string;
  status: 'NEW' | 'REVIEWED';
  createdAtLabel: string;
}

export interface PersistedIncidentBriefing {
  id: string;
  ownerId: string;
  briefingId: string;
  briefingTitle: string;
  postureLevel: 'CRITICAL' | 'ELEVATED' | 'GUARDED' | 'NOMINAL';
  shiftWindow: string;
  audience: string;
  executiveSummary: string;
  activeIncidentBullets: string[];
  containmentBullets: string[];
  handoverActions: string[];
  watchListIndicators: string[];
  model: string;
  createdAtLabel: string;
}

export type ExecutiveSectorType =
  | 'FINANCIAL_DORA'
  | 'ENERGY_NIS2'
  | 'TELECOM_SUBSEA'
  | 'INDUSTRIAL_OT'
  | 'AEROSPACE_MARITIME_MILITARY';

export interface PersistedExecutiveScenario {
  id: string;
  ownerId: string;
  scenarioId: string;
  scenarioName: string;
  sector: ExecutiveSectorType;
  annualRevenueEurM: number;
  managedNodes: number;
  legacyToolSpendEurK: number;
  aegisAnnualCostEur: number;
  totalAnnualBenefitEur: number;
  netRoiPct: number;
  paybackMonths: number;
  createdAtLabel: string;
}

export type SupportPriority = 'P1_CRITICAL' | 'P2_HIGH' | 'P3_MEDIUM' | 'P4_LOW';
export type SupportTier =
  | 'L1_SOC_NETOPS'
  | 'L2_DFIR_KERNEL'
  | 'L3_VENDOR_ARCH'
  | 'L4_CISO_EXEC';
export type SupportTicketStatus = 'OPEN' | 'TRIAGING' | 'ESCALATED' | 'CONTAINED' | 'RESOLVED';

export interface PersistedSupportTicket {
  id: string;
  ownerId: string;
  ticketId: string;
  title: string;
  priority: SupportPriority;
  escalationTier: SupportTier;
  status: SupportTicketStatus;
  affectedAsset: string;
  srcIp: string;
  dstIp: string;
  protocol: string;
  wiresharkFilter: string;
  ebpfTraceId: string;
  chainHash: string;
  assignee: string;
  summary: string;
  resolutionNotes: string;
  createdAtLabel: string;
  updatedAtLabel: string;
}

export type PrivilegedTargetTier =
  | 'TIER0_FIREWALL_KERNEL'
  | 'TRANSATLANTIC_BACKHAUL'
  | 'HSM_KMS_ROOT'
  | 'OT_SCADA_DIODE'
  | 'AERO_MARITIME_NAV';

export type PrivilegedSessionStatus = 'PENDING_APPROVAL' | 'ACTIVE' | 'REVOKED' | 'EXPIRED';

export interface PersistedPrivilegedSession {
  id: string;
  ownerId: string;
  sessionId: string;
  requester: string;
  targetAsset: string;
  targetTier: PrivilegedTargetTier;
  protocol: 'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE';
  ttlMinutes: number;
  justification: string;
  approver: string;
  status: PrivilegedSessionStatus;
  complianceFrameworks: string[];
  auditHash: string;
  createdAtLabel: string;
  updatedAtLabel: string;
}

interface FirebaseContextValue {
  user: User | null;
  authReady: boolean;
  isSigningIn: boolean;
  authError: string | null;
  isAdmin: boolean;
  signInWithGoogle: () => Promise<User | null>;
  signOutUser: () => Promise<void>;
  socConfig: SavedSocConfiguration | null;
  saveSocConfig: (next: SavedSocConfiguration) => Promise<void>;
  partnerInquiries: PersistedPartnerInquiry[];
  submitPartnerInquiry: (input: {
    organization: string;
    contactEmail: string;
    inquiryType: 'INVESTOR_DATA_ROOM' | 'DESIGN_PARTNER_PILOT';
    fleetScale: string;
    primaryStack: string;
  }) => Promise<string>;
  savedBriefings: PersistedIncidentBriefing[];
  saveIncidentBriefing: (input: {
    briefingTitle: string;
    postureLevel: string;
    shiftWindow: string;
    audience: string;
    executiveSummary: string;
    activeIncidentBullets: string[];
    containmentBullets: string[];
    handoverActions: string[];
    watchListIndicators: string[];
    model: string;
  }) => Promise<string>;
  savedScenarios: PersistedExecutiveScenario[];
  saveExecutiveScenario: (input: {
    scenarioName: string;
    sector: ExecutiveSectorType;
    annualRevenueEurM: number;
    managedNodes: number;
    legacyToolSpendEurK: number;
    aegisAnnualCostEur: number;
    totalAnnualBenefitEur: number;
    netRoiPct: number;
    paybackMonths: number;
  }) => Promise<string>;
  supportTickets: PersistedSupportTicket[];
  createSupportTicket: (input: {
    title: string;
    priority: SupportPriority;
    escalationTier: SupportTier;
    affectedAsset: string;
    srcIp: string;
    dstIp: string;
    protocol: string;
    wiresharkFilter: string;
    ebpfTraceId: string;
    chainHash: string;
    assignee: string;
    summary: string;
  }) => Promise<string>;
  updateSupportTicket: (
    ticketId: string,
    patch: {
      status?: SupportTicketStatus;
      escalationTier?: SupportTier;
      assignee?: string;
      resolutionNotes?: string;
      wiresharkFilter?: string;
    }
  ) => Promise<void>;
  privilegedSessions: PersistedPrivilegedSession[];
  requestPrivilegedSession: (input: {
    requester: string;
    targetAsset: string;
    targetTier: PrivilegedTargetTier;
    protocol: 'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE';
    ttlMinutes: number;
    justification: string;
    complianceFrameworks: string[];
    auditHash: string;
  }) => Promise<string>;
  updatePrivilegedSessionStatus: (
    sessionId: string,
    status: 'ACTIVE' | 'REVOKED' | 'EXPIRED',
    approver?: string
  ) => Promise<void>;
}

const ADMIN_EMAIL = 'umoorjani.msv@gmail.com';

const FirebaseContext = createContext<FirebaseContextValue>({
  user: null,
  authReady: false,
  isSigningIn: false,
  authError: null,
  isAdmin: false,
  signInWithGoogle: async () => null,
  signOutUser: async () => {},
  socConfig: null,
  saveSocConfig: async () => {},
  partnerInquiries: [],
  submitPartnerInquiry: async () => '',
  savedBriefings: [],
  saveIncidentBriefing: async () => '',
  savedScenarios: [],
  saveExecutiveScenario: async () => '',
  supportTickets: [],
  createSupportTicket: async () => '',
  updateSupportTicket: async () => {},
  privilegedSessions: [],
  requestPrivilegedSession: async () => '',
  updatePrivilegedSessionStatus: async () => {},
});

export const FirebaseProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState<boolean>(false);
  const [isSigningIn, setIsSigningIn] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [socConfig, setSocConfig] = useState<SavedSocConfiguration | null>(null);
  const [partnerInquiries, setPartnerInquiries] = useState<PersistedPartnerInquiry[]>([]);
  const [savedBriefings, setSavedBriefings] = useState<PersistedIncidentBriefing[]>([]);
  const [savedScenarios, setSavedScenarios] = useState<PersistedExecutiveScenario[]>([]);
  const [supportTickets, setSupportTickets] = useState<PersistedSupportTicket[]>([]);
  const [privilegedSessions, setPrivilegedSessions] = useState<PersistedPrivilegedSession[]>([]);

  const isAdmin = Boolean(user?.emailVerified && user?.email === ADMIN_EMAIL);

  // Sync user profile in /users/{uid} upon verified sign-in
  const syncUserProfile = useCallback(async (signedInUser: User) => {
    if (!signedInUser.emailVerified) return;
    const path = `users/${signedInUser.uid}`;
    const userRef = doc(db, 'users', signedInUser.uid);
    try {
      const snap = await getDoc(userRef);
      const displayName = truncateString(
        signedInUser.displayName || signedInUser.email?.split('@')[0] || 'SOC Operator',
        120,
        'SOC Operator'
      );
      const email = truncateString(signedInUser.email || '', 160, 'operator@aegiscore.eu');
      const photoURL = signedInUser.photoURL ? signedInUser.photoURL.slice(0, 512) : '';

      if (!snap.exists()) {
        const payload: Record<string, unknown> = {
          uid: signedInUser.uid,
          displayName,
          email,
          role: 'operator',
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        };
        if (photoURL) payload.photoURL = photoURL;
        await setDoc(userRef, payload);
      } else {
        const updatePayload: Record<string, unknown> = {
          displayName,
          updatedAt: serverTimestamp(),
        };
        if (photoURL) updatePayload.photoURL = photoURL;
        await updateDoc(userRef, updatePayload);
      }
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, path);
    }
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (nextUser) => {
      setUser(nextUser);
      setAuthReady(true);
      if (nextUser && nextUser.emailVerified) {
        void syncUserProfile(nextUser).catch((err) => {
          setAuthError(err instanceof Error ? err.message : 'Profile sync failed.');
        });
      } else {
        setSocConfig(null);
        setPartnerInquiries([]);
        setSavedBriefings([]);
        setSavedScenarios([]);
        setSupportTickets([]);
        setPrivilegedSessions([]);
      }
    });
    return () => unsubscribe();
  }, [syncUserProfile]);

  // Listen to per-user saved SOC configuration once authenticated
  useEffect(() => {
    if (!authReady || !user || !user.emailVerified) return;
    const cfgPath = `socConfigurations/${user.uid}`;
    const cfgRef = doc(db, 'socConfigurations', user.uid);
    const unsubCfg = onSnapshot(
      cfgRef,
      (snap) => {
        if (snap.exists()) {
          const data = snap.data();
          setSocConfig({
            preferredLanguage: (data.preferredLanguage as LanguageCode) || 'en',
            carbonAwareEnabled: Boolean(data.carbonAwareEnabled),
            defaultCarbonTargetPct: Number(data.defaultCarbonTargetPct) || 35,
            autonomousSoarMode: Boolean(data.autonomousSoarMode),
          });
        }
      },
      (error) => {
        handleFirestoreError(error, OperationType.GET, cfgPath);
      }
    );

    // Listen to user's own partner inquiries (or all inquiries for verified bootstrap admin)
    const inqPath = 'partnerInquiries';
    const inqQuery =
      user.email === ADMIN_EMAIL
        ? query(collection(db, inqPath))
        : query(collection(db, inqPath), where('ownerId', '==', user.uid));

    const unsubInq = onSnapshot(
      inqQuery,
      (snapshot) => {
        const list: PersistedPartnerInquiry[] = snapshot.docs.map((d) => {
          const data = d.data();
          const ts = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : '';
          return {
            id: d.id,
            ownerId: String(data.ownerId || ''),
            organization: String(data.organization || ''),
            contactEmail: String(data.contactEmail || ''),
            inquiryType:
              data.inquiryType === 'DESIGN_PARTNER_PILOT'
                ? 'DESIGN_PARTNER_PILOT'
                : 'INVESTOR_DATA_ROOM',
            fleetScale: String(data.fleetScale || ''),
            primaryStack: String(data.primaryStack || ''),
            status: data.status === 'REVIEWED' ? 'REVIEWED' : 'NEW',
            createdAtLabel: ts ? ts.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
          };
        });
        list.sort((a, b) => b.createdAtLabel.localeCompare(a.createdAtLabel));
        setPartnerInquiries(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, inqPath);
      }
    );

    // Listen to saved Gemini incident briefings
    const briefPath = 'incidentBriefings';
    const briefQuery =
      user.email === ADMIN_EMAIL
        ? query(collection(db, briefPath))
        : query(collection(db, briefPath), where('ownerId', '==', user.uid));

    const unsubBrief = onSnapshot(
      briefQuery,
      (snapshot) => {
        const list: PersistedIncidentBriefing[] = snapshot.docs.map((d) => {
          const data = d.data();
          const ts = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : '';
          const rawPosture = String(data.postureLevel || 'ELEVATED');
          const postureLevel: PersistedIncidentBriefing['postureLevel'] =
            rawPosture === 'CRITICAL' || rawPosture === 'GUARDED' || rawPosture === 'NOMINAL'
              ? rawPosture
              : 'ELEVATED';
          return {
            id: d.id,
            ownerId: String(data.ownerId || ''),
            briefingId: String(data.briefingId || d.id),
            briefingTitle: String(data.briefingTitle || ''),
            postureLevel,
            shiftWindow: String(data.shiftWindow || ''),
            audience: String(data.audience || ''),
            executiveSummary: String(data.executiveSummary || ''),
            activeIncidentBullets: Array.isArray(data.activeIncidentBullets)
              ? data.activeIncidentBullets.map(String)
              : [],
            containmentBullets: Array.isArray(data.containmentBullets)
              ? data.containmentBullets.map(String)
              : [],
            handoverActions: Array.isArray(data.handoverActions)
              ? data.handoverActions.map(String)
              : [],
            watchListIndicators: Array.isArray(data.watchListIndicators)
              ? data.watchListIndicators.map(String)
              : [],
            model: String(data.model || 'gemini-4-hydrogen'),
            createdAtLabel: ts ? ts.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
          };
        });
        list.sort((a, b) => b.createdAtLabel.localeCompare(a.createdAtLabel));
        setSavedBriefings(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, briefPath);
      }
    );

    // Listen to saved CFO / Pan-European Executive Scenarios
    const scenPath = 'executiveScenarios';
    const scenQuery =
      user.email === ADMIN_EMAIL
        ? query(collection(db, scenPath))
        : query(collection(db, scenPath), where('ownerId', '==', user.uid));

    const unsubScen = onSnapshot(
      scenQuery,
      (snapshot) => {
        const list: PersistedExecutiveScenario[] = snapshot.docs.map((d) => {
          const data = d.data();
          const ts = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : '';
          return {
            id: d.id,
            ownerId: String(data.ownerId || ''),
            scenarioId: String(data.scenarioId || d.id),
            scenarioName: String(data.scenarioName || ''),
            sector: (data.sector as ExecutiveSectorType) || 'FINANCIAL_DORA',
            annualRevenueEurM: Number(data.annualRevenueEurM) || 0,
            managedNodes: Number(data.managedNodes) || 0,
            legacyToolSpendEurK: Number(data.legacyToolSpendEurK) || 0,
            aegisAnnualCostEur: Number(data.aegisAnnualCostEur) || 0,
            totalAnnualBenefitEur: Number(data.totalAnnualBenefitEur) || 0,
            netRoiPct: Number(data.netRoiPct) || 0,
            paybackMonths: Number(data.paybackMonths) || 0,
            createdAtLabel: ts ? ts.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
          };
        });
        list.sort((a, b) => b.createdAtLabel.localeCompare(a.createdAtLabel));
        setSavedScenarios(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, scenPath);
      }
    );

    // Listen to multi-tier support tickets
    const ticketPath = 'supportTickets';
    const ticketQuery =
      user.email === ADMIN_EMAIL
        ? query(collection(db, ticketPath))
        : query(collection(db, ticketPath), where('ownerId', '==', user.uid));

    const unsubTickets = onSnapshot(
      ticketQuery,
      (snapshot) => {
        const list: PersistedSupportTicket[] = snapshot.docs.map((d) => {
          const data = d.data();
          const createdTs = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : '';
          const updatedTs = data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : '';
          return {
            id: d.id,
            ownerId: String(data.ownerId || ''),
            ticketId: String(data.ticketId || d.id),
            title: String(data.title || ''),
            priority: (data.priority as SupportPriority) || 'P2_HIGH',
            escalationTier: (data.escalationTier as SupportTier) || 'L1_SOC_NETOPS',
            status: (data.status as SupportTicketStatus) || 'OPEN',
            affectedAsset: String(data.affectedAsset || ''),
            srcIp: String(data.srcIp || ''),
            dstIp: String(data.dstIp || ''),
            protocol: String(data.protocol || 'TCP'),
            wiresharkFilter: String(data.wiresharkFilter || ''),
            ebpfTraceId: String(data.ebpfTraceId || ''),
            chainHash: String(data.chainHash || ''),
            assignee: String(data.assignee || ''),
            summary: String(data.summary || ''),
            resolutionNotes: String(data.resolutionNotes || ''),
            createdAtLabel: createdTs ? createdTs.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
            updatedAtLabel: updatedTs ? updatedTs.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
          };
        });
        list.sort((a, b) => b.createdAtLabel.localeCompare(a.createdAtLabel));
        setSupportTickets(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, ticketPath);
      }
    );

    // Listen to PAM JIT privileged sessions
    const pamPath = 'privilegedSessions';
    const pamQuery =
      user.email === ADMIN_EMAIL
        ? query(collection(db, pamPath))
        : query(collection(db, pamPath), where('ownerId', '==', user.uid));

    const unsubPam = onSnapshot(
      pamQuery,
      (snapshot) => {
        const list: PersistedPrivilegedSession[] = snapshot.docs.map((d) => {
          const data = d.data();
          const createdTs = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : '';
          const updatedTs = data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : '';
          return {
            id: d.id,
            ownerId: String(data.ownerId || ''),
            sessionId: String(data.sessionId || d.id),
            requester: String(data.requester || ''),
            targetAsset: String(data.targetAsset || ''),
            targetTier: (data.targetTier as PrivilegedTargetTier) || 'TIER0_FIREWALL_KERNEL',
            protocol:
              data.protocol === 'HTTPS_MTLS' ||
              data.protocol === 'HSM_QUORUM' ||
              data.protocol === 'OT_DIODE_CONSOLE'
                ? data.protocol
                : 'SSH_CERT',
            ttlMinutes: Number(data.ttlMinutes) || 30,
            justification: String(data.justification || ''),
            approver: String(data.approver || 'Awaiting Four-Eyes Approver'),
            status: (data.status as PrivilegedSessionStatus) || 'PENDING_APPROVAL',
            complianceFrameworks: Array.isArray(data.complianceFrameworks)
              ? data.complianceFrameworks.map(String)
              : ['NIST-800-53'],
            auditHash: String(data.auditHash || ''),
            createdAtLabel: createdTs ? createdTs.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
            updatedAtLabel: updatedTs ? updatedTs.replace('T', ' ').slice(0, 19) + ' UTC' : 'Just now',
          };
        });
        list.sort((a, b) => b.createdAtLabel.localeCompare(a.createdAtLabel));
        setPrivilegedSessions(list);
      },
      (error) => {
        handleFirestoreError(error, OperationType.LIST, pamPath);
      }
    );

    return () => {
      unsubCfg();
      unsubInq();
      unsubBrief();
      unsubScen();
      unsubTickets();
      unsubPam();
    };
  }, [authReady, user]);

  const signInWithGoogle = useCallback(async (): Promise<User | null> => {
    setAuthError(null);
    setIsSigningIn(true);
    try {
      const result = await signInWithPopup(auth, googleProvider);
      return result.user;
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Google Sign-In failed.';
      setAuthError(msg);
      return null;
    } finally {
      setIsSigningIn(false);
    }
  }, []);

  const signOutUser = useCallback(async () => {
    setAuthError(null);
    await signOut(auth);
  }, []);

  const saveSocConfig = useCallback(
    async (next: SavedSocConfiguration) => {
      if (!user || !user.emailVerified) return;
      const path = `socConfigurations/${user.uid}`;
      const ref = doc(db, 'socConfigurations', user.uid);
      const clampedTarget = Math.max(5, Math.min(95, Math.round(next.defaultCarbonTargetPct)));
      const payload = {
        ownerId: user.uid,
        preferredLanguage: next.preferredLanguage,
        carbonAwareEnabled: Boolean(next.carbonAwareEnabled),
        defaultCarbonTargetPct: clampedTarget,
        autonomousSoarMode: Boolean(next.autonomousSoarMode),
        updatedAt: serverTimestamp(),
      };
      try {
        const snap = await getDoc(ref);
        if (snap.exists()) {
          await updateDoc(ref, {
            preferredLanguage: payload.preferredLanguage,
            carbonAwareEnabled: payload.carbonAwareEnabled,
            defaultCarbonTargetPct: payload.defaultCarbonTargetPct,
            autonomousSoarMode: payload.autonomousSoarMode,
            updatedAt: serverTimestamp(),
          });
        } else {
          await setDoc(ref, payload);
        }
        setSocConfig({
          ...next,
          defaultCarbonTargetPct: clampedTarget,
        });
      } catch (error) {
        handleFirestoreError(error, OperationType.WRITE, path);
      }
    },
    [user]
  );

  const submitPartnerInquiry = useCallback(
    async (input: {
      organization: string;
      contactEmail: string;
      inquiryType: 'INVESTOR_DATA_ROOM' | 'DESIGN_PARTNER_PILOT';
      fleetScale: string;
      primaryStack: string;
    }): Promise<string> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to persist inquiries to Firestore.');
      }
      const inquiryId = sanitizeFirestoreId(`INQ-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`);
      const path = `partnerInquiries/${inquiryId}`;
      const payload = {
        ownerId: user.uid,
        organization: truncateString(input.organization, 160, 'Prospective Partner'),
        contactEmail: truncateString(input.contactEmail, 160, user.email || 'contact@partner.eu'),
        inquiryType: input.inquiryType,
        fleetScale: truncateString(input.fleetScale, 120, 'Pilot Scope'),
        primaryStack: truncateString(input.primaryStack, 160, 'Sovereign Hybrid'),
        status: 'NEW',
        createdAt: serverTimestamp(),
      };
      try {
        await setDoc(doc(db, 'partnerInquiries', inquiryId), payload);
        return inquiryId;
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    },
    [user]
  );

  const saveIncidentBriefing = useCallback(
    async (input: {
      briefingTitle: string;
      postureLevel: string;
      shiftWindow: string;
      audience: string;
      executiveSummary: string;
      activeIncidentBullets: string[];
      containmentBullets: string[];
      handoverActions: string[];
      watchListIndicators: string[];
      model: string;
    }): Promise<string> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to persist briefings to Firestore.');
      }
      const briefingId = sanitizeFirestoreId(
        `BRF-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`
      );
      const path = `incidentBriefings/${briefingId}`;
      const normalizedPosture = ['CRITICAL', 'ELEVATED', 'GUARDED', 'NOMINAL'].includes(
        input.postureLevel.toUpperCase()
      )
        ? input.postureLevel.toUpperCase()
        : 'ELEVATED';

      const sanitizeList = (items: string[], maxLen: number, fallback: string) => {
        const cleaned = items
          .map((item) => truncateString(item, 240, ''))
          .filter(Boolean)
          .slice(0, maxLen);
        return cleaned.length > 0 ? cleaned : [fallback];
      };

      const payload = {
        ownerId: user.uid,
        briefingId,
        briefingTitle: truncateString(input.briefingTitle, 180, 'SOC Shift Handover Briefing'),
        postureLevel: normalizedPosture,
        shiftWindow: truncateString(input.shiftWindow, 120, 'Shift Handover'),
        audience: truncateString(input.audience, 120, 'SOC Analysts'),
        executiveSummary: truncateString(
          input.executiveSummary,
          1200,
          'Shift handover summary generated from live telemetry.'
        ),
        activeIncidentBullets: sanitizeList(
          input.activeIncidentBullets,
          10,
          'Active SOC telemetry stream monitored.'
        ),
        containmentBullets: sanitizeList(
          input.containmentBullets,
          10,
          'Automated perimeter containment verified.'
        ),
        handoverActions: sanitizeList(
          input.handoverActions,
          10,
          'Continue monitoring border and EDR sensors.'
        ),
        watchListIndicators: input.watchListIndicators
          .map((item) => truncateString(item, 140, ''))
          .filter(Boolean)
          .slice(0, 15),
        model: truncateString(input.model, 64, 'gemini-4-hydrogen'),
        createdAt: serverTimestamp(),
      };

      try {
        await setDoc(doc(db, 'incidentBriefings', briefingId), payload);
        return briefingId;
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    },
    [user]
  );

  const saveExecutiveScenario = useCallback(
    async (input: {
      scenarioName: string;
      sector: ExecutiveSectorType;
      annualRevenueEurM: number;
      managedNodes: number;
      legacyToolSpendEurK: number;
      aegisAnnualCostEur: number;
      totalAnnualBenefitEur: number;
      netRoiPct: number;
      paybackMonths: number;
    }): Promise<string> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to persist CFO scenarios to Firestore.');
      }
      const scenarioId = sanitizeFirestoreId(
        `CFO-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`
      );
      const path = `executiveScenarios/${scenarioId}`;
      const payload = {
        ownerId: user.uid,
        scenarioId,
        scenarioName: truncateString(input.scenarioName, 160, 'Pan-European Board Case'),
        sector: input.sector,
        annualRevenueEurM: Math.max(1, Math.min(500000, Number(input.annualRevenueEurM) || 100)),
        managedNodes: Math.max(10, Math.min(500000, Math.round(Number(input.managedNodes) || 500))),
        legacyToolSpendEurK: Math.max(
          0,
          Math.min(500000, Number(input.legacyToolSpendEurK) || 0)
        ),
        aegisAnnualCostEur: Math.max(
          0,
          Math.min(500000000, Math.round(Number(input.aegisAnnualCostEur) || 0))
        ),
        totalAnnualBenefitEur: Math.max(
          0,
          Math.min(5000000000, Math.round(Number(input.totalAnnualBenefitEur) || 0))
        ),
        netRoiPct: Math.max(-100, Math.min(100000, Number(input.netRoiPct.toFixed(1)) || 0)),
        paybackMonths: Math.max(0, Math.min(1200, Number(input.paybackMonths.toFixed(1)) || 0)),
        createdAt: serverTimestamp(),
      };

      try {
        await setDoc(doc(db, 'executiveScenarios', scenarioId), payload);
        return scenarioId;
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    },
    [user]
  );

  const createSupportTicket = useCallback(
    async (input: {
      title: string;
      priority: SupportPriority;
      escalationTier: SupportTier;
      affectedAsset: string;
      srcIp: string;
      dstIp: string;
      protocol: string;
      wiresharkFilter: string;
      ebpfTraceId: string;
      chainHash: string;
      assignee: string;
      summary: string;
    }): Promise<string> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to persist support tickets to Firestore.');
      }
      const ticketId = sanitizeFirestoreId(
        `TKT-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`
      );
      const path = `supportTickets/${ticketId}`;
      const payload = {
        ownerId: user.uid,
        ticketId,
        title: truncateString(input.title, 180, 'SOC Escalation Ticket'),
        priority: input.priority,
        escalationTier: input.escalationTier,
        status: 'OPEN',
        affectedAsset: truncateString(input.affectedAsset, 120, 'obsd-gw-edge-alpha'),
        srcIp: truncateString(input.srcIp, 64, '0.0.0.0'),
        dstIp: truncateString(input.dstIp, 64, '10.200.0.1'),
        protocol: truncateString(input.protocol, 24, 'TCP'),
        wiresharkFilter: truncateString(input.wiresharkFilter, 240, 'tcp'),
        ebpfTraceId: truncateString(input.ebpfTraceId, 120, `xdp-flow-${Date.now()}`),
        chainHash: truncateString(input.chainHash, 128, 'sha256-0000000000000000'),
        assignee: truncateString(input.assignee, 120, 'On-Call Duty Engineer'),
        summary: truncateString(input.summary, 1200, 'Packet anomaly ticket opened from SOC console.'),
        resolutionNotes: '',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };
      try {
        await setDoc(doc(db, 'supportTickets', ticketId), payload);
        return ticketId;
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    },
    [user]
  );

  const updateSupportTicket = useCallback(
    async (
      ticketId: string,
      patch: {
        status?: SupportTicketStatus;
        escalationTier?: SupportTier;
        assignee?: string;
        resolutionNotes?: string;
        wiresharkFilter?: string;
      }
    ): Promise<void> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to update tickets in Firestore.');
      }
      const safeId = sanitizeFirestoreId(ticketId);
      const path = `supportTickets/${safeId}`;
      const payload: Record<string, unknown> = {
        updatedAt: serverTimestamp(),
      };
      if (patch.status) payload.status = patch.status;
      if (patch.escalationTier) payload.escalationTier = patch.escalationTier;
      if (patch.assignee !== undefined) {
        payload.assignee = truncateString(patch.assignee, 120, 'On-Call Duty Engineer');
      }
      if (patch.resolutionNotes !== undefined) {
        payload.resolutionNotes = truncateString(patch.resolutionNotes, 1200, '');
      }
      if (patch.wiresharkFilter !== undefined) {
        payload.wiresharkFilter = truncateString(patch.wiresharkFilter, 240, 'tcp');
      }
      try {
        await updateDoc(doc(db, 'supportTickets', safeId), payload);
      } catch (error) {
        handleFirestoreError(error, OperationType.UPDATE, path);
      }
    },
    [user]
  );

  const requestPrivilegedSession = useCallback(
    async (input: {
      requester: string;
      targetAsset: string;
      targetTier: PrivilegedTargetTier;
      protocol: 'SSH_CERT' | 'HTTPS_MTLS' | 'HSM_QUORUM' | 'OT_DIODE_CONSOLE';
      ttlMinutes: number;
      justification: string;
      complianceFrameworks: string[];
      auditHash: string;
    }): Promise<string> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to persist PAM sessions in Firestore.');
      }
      const sessionId = sanitizeFirestoreId(
        `PAM-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`
      );
      const path = `privilegedSessions/${sessionId}`;
      const frameworks = input.complianceFrameworks
        .map((f) => truncateString(f, 40, ''))
        .filter(Boolean)
        .slice(0, 8);
      const payload = {
        ownerId: user.uid,
        sessionId,
        requester: truncateString(input.requester, 160, user.email || 'operator@aegiscore.eu'),
        targetAsset: truncateString(input.targetAsset, 160, 'obsd-gw-paris-01'),
        targetTier: input.targetTier,
        protocol: input.protocol,
        ttlMinutes: Math.max(5, Math.min(240, Math.round(input.ttlMinutes || 30))),
        justification: truncateString(input.justification, 600, 'Authorized JIT maintenance.'),
        approver: 'Awaiting Four-Eyes Approver',
        status: 'PENDING_APPROVAL',
        complianceFrameworks: frameworks.length > 0 ? frameworks : ['NIST-800-53'],
        auditHash: truncateString(input.auditHash, 128, 'sha256-0000000000000000'),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };
      try {
        await setDoc(doc(db, 'privilegedSessions', sessionId), payload);
        return sessionId;
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    },
    [user]
  );

  const updatePrivilegedSessionStatus = useCallback(
    async (
      sessionId: string,
      status: 'ACTIVE' | 'REVOKED' | 'EXPIRED',
      approver?: string
    ): Promise<void> => {
      if (!user || !user.emailVerified) {
        throw new Error('Sign in with a verified Google account to update PAM sessions in Firestore.');
      }
      const safeId = sanitizeFirestoreId(sessionId);
      const path = `privilegedSessions/${safeId}`;
      const payload: Record<string, unknown> = {
        status,
        updatedAt: serverTimestamp(),
      };
      if (status === 'ACTIVE' && approver) {
        payload.approver = truncateString(approver, 160, user.email || 'ciso.approver@aegiscore.eu');
      }
      try {
        await updateDoc(doc(db, 'privilegedSessions', safeId), payload);
      } catch (error) {
        handleFirestoreError(error, OperationType.UPDATE, path);
      }
    },
    [user]
  );

  return (
    <FirebaseContext.Provider
      value={{
        user,
        authReady,
        isSigningIn,
        authError,
        isAdmin,
        signInWithGoogle,
        signOutUser,
        socConfig,
        saveSocConfig,
        partnerInquiries,
        submitPartnerInquiry,
        savedBriefings,
        saveIncidentBriefing,
        savedScenarios,
        saveExecutiveScenario,
        supportTickets,
        createSupportTicket,
        updateSupportTicket,
        privilegedSessions,
        requestPrivilegedSession,
        updatePrivilegedSessionStatus,
      }}
    >
      {children}
    </FirebaseContext.Provider>
  );
};

export const useFirebase = () => useContext(FirebaseContext);
