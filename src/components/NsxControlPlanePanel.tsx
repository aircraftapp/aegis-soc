import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  Activity,
  ArrowRightLeft,
  Check,
  CheckCircle2,
  Copy,
  Layers,
  Lock,
  Network,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  db,
  handleFirestoreError,
  OperationType,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import { useFirebase } from '../context/FirebaseContext';
import { FirewallNode } from '../types/security';

export type NsxPlatformTier =
  | 'NSX_T_DFW'
  | 'NSX_T_TIER0_GATEWAY'
  | 'NSX_ADVANCED_ATP_IDS'
  | 'NSX_ADVANCED_ALB_WAF';

export type NsxEnforcementAction =
  | 'DROP'
  | 'REJECT'
  | 'ALLOW'
  | 'DETECT_PREVENT'
  | 'WAF_ENFORCE';

export type NsxPolicyStatus = 'DEPLOYED' | 'STAGED' | 'ROLLED_BACK';

export interface NsxPolicyItem {
  policyId: string;
  platformTier: NsxPlatformTier;
  policyName: string;
  segmentScope: string;
  enforcementAction: NsxEnforcementAction;
  securityGroupTag: string;
  serviceProtocol: string;
  status: NsxPolicyStatus;
  revisionNumber: number;
  syncedToCloud?: boolean;
}

const DEFAULT_NSX_POLICIES: NsxPolicyItem[] = [
  {
    policyId: 'NSX-DFW-01',
    platformTier: 'NSX_T_DFW',
    policyName: 'Emergency East-West Quarantine Isolate',
    segmentScope: 'AegisCore_Quarantine_Tags -> ANY (Hypervisor vNIC)',
    enforcementAction: 'DROP',
    securityGroupTag: 'tag:aegis-quarantine',
    serviceProtocol: 'ANY (L2-L4 Stateful)',
    status: 'DEPLOYED',
    revisionNumber: 4,
  },
  {
    policyId: 'NSX-DFW-02',
    platformTier: 'NSX_T_DFW',
    policyName: 'Zero-Trust App-K8s to Core-DB Micro-Segmentation',
    segmentScope: 'NSGroup:App-K8s-Workloads -> NSGroup:Core-DB-IAM-Vault',
    enforcementAction: 'REJECT',
    securityGroupTag: 'tag:tier-db-vault',
    serviceProtocol: 'TCP/5432 (TLS Only)',
    status: 'DEPLOYED',
    revisionNumber: 7,
  },
  {
    policyId: 'NSX-T0-03',
    platformTier: 'NSX_T_TIER0_GATEWAY',
    policyName: 'Tier-0 Active-Active BGP RPKI & Edge Ingress Guard',
    segmentScope: 'Tier-0 VRF-Prod -> Untrust ISP Uplinks (ECMP)',
    enforcementAction: 'DROP',
    securityGroupTag: 'tag:t0-edge-rpki',
    serviceProtocol: 'BGP/179 + Geneve/6081',
    status: 'DEPLOYED',
    revisionNumber: 3,
  },
  {
    policyId: 'NSX-ATP-04',
    platformTier: 'NSX_ADVANCED_ATP_IDS',
    policyName: 'Distributed IPS: Fileless memfd & C2 Beacon Prevent',
    segmentScope: 'VLAN-40 Jump Tier <-> VLAN-80 K8s Fabric (East-West)',
    enforcementAction: 'DETECT_PREVENT',
    securityGroupTag: 'profile:Critical-High-Prevent',
    serviceProtocol: 'L7 DPI · TLS/443, K8s/6443',
    status: 'DEPLOYED',
    revisionNumber: 9,
  },
  {
    policyId: 'NSX-ATP-05',
    platformTier: 'NSX_ADVANCED_ATP_IDS',
    policyName: 'NSX Intelligence NDR: Exfiltration Staging Interception',
    segmentScope: 'NSGroup:App-K8s-Workloads -> NSGroup:Core-DB-IAM-Vault',
    enforcementAction: 'DETECT_PREVENT',
    securityGroupTag: 'ndr:exfil-staging-guard',
    serviceProtocol: 'TCP/5432, DNS/53 Tunnel',
    status: 'DEPLOYED',
    revisionNumber: 5,
  },
  {
    policyId: 'NSX-ALB-06',
    platformTier: 'NSX_ADVANCED_ALB_WAF',
    policyName: 'NSX-ALB (Avi) L7 WAF Positive Security & GraphQL Guard',
    segmentScope: 'Avi-SE VirtualService: aegis-api-edge (OWASP CRS 4.0)',
    enforcementAction: 'WAF_ENFORCE',
    securityGroupTag: 'waf:owasp-crs4-graphql',
    serviceProtocol: 'HTTPS/443 (ML-KEM Hybrid)',
    status: 'DEPLOYED',
    revisionNumber: 6,
  },
  {
    policyId: 'NSX-ALB-07',
    platformTier: 'NSX_ADVANCED_ALB_WAF',
    policyName: 'Avi VirtualService Auto-Scale Pool & DFW Backend Sync',
    segmentScope: 'Avi-VRF: eu-sovereign-banking -> NSX-DFW Backend Pool',
    enforcementAction: 'WAF_ENFORCE',
    securityGroupTag: 'avi:se-pool-sync-vrf01',
    serviceProtocol: 'HTTPS/443 · mTLS Backend',
    status: 'STAGED',
    revisionNumber: 2,
  },
];

const TIER_META: Record<
  NsxPlatformTier,
  { badge: string; label: string; textClass: string; borderClass: string }
> = {
  NSX_T_DFW: {
    badge: 'NSX-T DFW',
    label: 'NSX-T 4.2 Distributed Firewall',
    textClass: 'text-cyan-300',
    borderClass: 'border-cyan-500/40',
  },
  NSX_T_TIER0_GATEWAY: {
    badge: 'NSX-T T0',
    label: 'NSX-T Tier-0/T1 Gateway',
    textClass: 'text-blue-300',
    borderClass: 'border-blue-500/40',
  },
  NSX_ADVANCED_ATP_IDS: {
    badge: 'NSX-ATP IPS',
    label: 'NSX Advanced Distributed IDS/IPS & NDR',
    textClass: 'text-amber-300',
    borderClass: 'border-amber-500/40',
  },
  NSX_ADVANCED_ALB_WAF: {
    badge: 'NSX-ALB WAF',
    label: 'NSX Advanced Load Balancer (Avi) WAF',
    textClass: 'text-purple-300',
    borderClass: 'border-purple-500/40',
  },
};

export type NsxAviSyncMode =
  | 'ATOMIC_DUAL_API'
  | 'NSX_T_POLICY_ONLY'
  | 'AVI_ALB_WAF_ONLY'
  | 'DRY_RUN_DIFF';

export interface NsxFleetSyncSummary {
  nsxTPolicyCount: number;
  aviAlbPolicyCount: number;
  revision: number;
  mode: NsxAviSyncMode;
  timestampUtc: string;
  detail: string;
}

interface NsxSyncLedgerEntry {
  id: string;
  timestampUtc: string;
  plane: 'NSX-T + Avi Dual' | 'NSX-T Policy API' | 'Avi ALB Controller';
  mode: NsxAviSyncMode;
  status: 'SYNCED' | 'DIFF_FOUND' | 'DRY_RUN';
  latencyMs: number;
  summary: string;
}

interface NsxControlPlanePanelProps {
  firewalls?: FirewallNode[];
  onSyncNsxFleetNodes?: (summary: NsxFleetSyncSummary) => void;
  onSelectFirewallNode?: (fwId: string) => void;
}

export const NsxControlPlanePanel: React.FC<NsxControlPlanePanelProps> = ({
  firewalls = [],
  onSyncNsxFleetNodes,
  onSelectFirewallNode,
}) => {
  const { user, authReady } = useFirebase();
  const [policies, setPolicies] = useState<NsxPolicyItem[]>(DEFAULT_NSX_POLICIES);
  const [tierFilter, setTierFilter] = useState<'ALL' | 'NSX_T' | 'NSX_ADV'>('ALL');
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>('NSX-DFW-01');
  const [isSyncingId, setIsSyncingId] = useState<string | null>(null);
  const [copiedPayload, setCopiedPayload] = useState(false);
  const [feedbackBanner, setFeedbackBanner] = useState<string | null>(null);
  const [isCreating, setIsCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [newTier, setNewTier] = useState<NsxPlatformTier>('NSX_T_DFW');
  const [newScope, setNewScope] = useState('NSGroup:DMZ-Edge -> NSGroup:App-K8s-Workloads');
  const [newProtocol, setNewProtocol] = useState('TCP/443, TCP/6443');

  // Dual-Plane NSX-T & NSX Advanced Load Balancer (Avi) Synchronization State
  const [syncMode, setSyncMode] = useState<NsxAviSyncMode>('ATOMIC_DUAL_API');
  const [isDualSyncing, setIsDualSyncing] = useState(false);
  const [syncRevision, setSyncRevision] = useState(18);
  const [nsxTLastSync, setNsxTLastSync] = useState('Just synced');
  const [aviLastSync, setAviLastSync] = useState('1 staged diff (NSX-ALB-07)');
  const [aviHasDrift, setAviHasDrift] = useState(true);
  const [nsxTHasDrift, setNsxTHasDrift] = useState(false);
  const [syncLedger, setSyncLedger] = useState<NsxSyncLedgerEntry[]>([
    {
      id: 'sync-init-1',
      timestampUtc: '06:41:08Z',
      plane: 'NSX-T + Avi Dual',
      mode: 'ATOMIC_DUAL_API',
      status: 'SYNCED',
      latencyMs: 142,
      summary: 'Pushed 3 NSX-T DFW/T0 policies (/policy/api/v1) and synchronized Avi SE VIP backend security group tags.',
    },
    {
      id: 'sync-init-2',
      timestampUtc: '06:43:29Z',
      plane: 'Avi ALB Controller',
      mode: 'DRY_RUN_DIFF',
      status: 'DIFF_FOUND',
      latencyMs: 64,
      summary: 'Detected staged Avi VirtualService policy NSX-ALB-07 awaiting atomic push to Service Engine pool.',
    },
  ]);

  const boundNsxNodes = useMemo(
    () => firewalls.filter((fw) => fw.type === 'vmware_nsxt' || fw.type === 'vmware_nsx_advanced'),
    [firewalls]
  );

  const nsxTPolicyCount = useMemo(
    () =>
      policies.filter(
        (p) => p.platformTier === 'NSX_T_DFW' || p.platformTier === 'NSX_T_TIER0_GATEWAY'
      ).length,
    [policies]
  );

  const aviAlbPolicyCount = useMemo(
    () =>
      policies.filter(
        (p) => p.platformTier === 'NSX_ADVANCED_ALB_WAF' || p.platformTier === 'NSX_ADVANCED_ATP_IDS'
      ).length,
    [policies]
  );

  const handleRunDualPlaneSync = useCallback(
    (overrideMode?: NsxAviSyncMode) => {
      const effectiveMode = overrideMode ?? syncMode;
      setIsDualSyncing(true);
      setFeedbackBanner(null);

      window.setTimeout(() => {
        const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
        const nextRev = effectiveMode === 'DRY_RUN_DIFF' ? syncRevision : syncRevision + 1;
        const latencyMs =
          effectiveMode === 'DRY_RUN_DIFF'
            ? 58
            : effectiveMode === 'ATOMIC_DUAL_API'
              ? 164
              : 108;

        if (effectiveMode !== 'DRY_RUN_DIFF') {
          setPolicies((prev) =>
            prev.map((p) => {
              const isNsxT =
                p.platformTier === 'NSX_T_DFW' || p.platformTier === 'NSX_T_TIER0_GATEWAY';
              const isAvi =
                p.platformTier === 'NSX_ADVANCED_ALB_WAF' ||
                p.platformTier === 'NSX_ADVANCED_ATP_IDS';
              const shouldDeploy =
                effectiveMode === 'ATOMIC_DUAL_API' ||
                (effectiveMode === 'NSX_T_POLICY_ONLY' && isNsxT) ||
                (effectiveMode === 'AVI_ALB_WAF_ONLY' && isAvi);
              if (shouldDeploy && p.status === 'STAGED') {
                return { ...p, status: 'DEPLOYED', revisionNumber: p.revisionNumber + 1 };
              }
              return p;
            })
          );
          setSyncRevision(nextRev);
          if (effectiveMode === 'ATOMIC_DUAL_API' || effectiveMode === 'NSX_T_POLICY_ONLY') {
            setNsxTLastSync(utcStamp);
            setNsxTHasDrift(false);
          }
          if (effectiveMode === 'ATOMIC_DUAL_API' || effectiveMode === 'AVI_ALB_WAF_ONLY') {
            setAviLastSync(utcStamp);
            setAviHasDrift(false);
          }
        }

        const planeLabel: NsxSyncLedgerEntry['plane'] =
          effectiveMode === 'NSX_T_POLICY_ONLY'
            ? 'NSX-T Policy API'
            : effectiveMode === 'AVI_ALB_WAF_ONLY'
              ? 'Avi ALB Controller'
              : 'NSX-T + Avi Dual';

        const summaryText =
          effectiveMode === 'DRY_RUN_DIFF'
            ? `Dry-run completed: ${policies.filter((p) => p.status === 'STAGED').length} staged diff(s) across ${nsxTPolicyCount} NSX-T and ${aviAlbPolicyCount} NSX Advanced / Avi policies.`
            : effectiveMode === 'NSX_T_POLICY_ONLY'
              ? `Synchronized ${nsxTPolicyCount} NSX-T DFW & Tier-0 policies (/policy/api/v1) across ${Math.max(1, boundNsxNodes.length)} fleet nodes (rev ${nextRev}).`
              : effectiveMode === 'AVI_ALB_WAF_ONLY'
                ? `Synchronized ${aviAlbPolicyCount} NSX Advanced ATP & Avi ALB WAF policies (/api/wafpolicy) to Service Engines (rev ${nextRev}).`
                : `Atomic Dual-API sync committed ${nsxTPolicyCount} NSX-T DFW/T0 + ${aviAlbPolicyCount} Avi ALB WAF policies to Firewall Fleet (rev ${nextRev}).`;

        setSyncLedger((prev) => [
          {
            id: `sync-${Date.now()}`,
            timestampUtc: utcStamp,
            plane: planeLabel,
            mode: effectiveMode,
            status: effectiveMode === 'DRY_RUN_DIFF' ? 'DRY_RUN' : 'SYNCED',
            latencyMs,
            summary: summaryText,
          },
          ...prev.slice(0, 7),
        ]);

        setFeedbackBanner(summaryText);

        if (effectiveMode !== 'DRY_RUN_DIFF' && onSyncNsxFleetNodes) {
          onSyncNsxFleetNodes({
            nsxTPolicyCount,
            aviAlbPolicyCount,
            revision: nextRev,
            mode: effectiveMode,
            timestampUtc: utcStamp,
            detail: summaryText,
          });
        }

        setIsDualSyncing(false);
      }, 620);
    },
    [
      aviAlbPolicyCount,
      boundNsxNodes.length,
      nsxTPolicyCount,
      onSyncNsxFleetNodes,
      policies,
      syncMode,
      syncRevision,
    ]
  );

  const isVerifiedUser = Boolean(authReady && user && user.emailVerified);

  // Subscribe to operator's persisted NSX policies when signed in (never auto-seeds)
  useEffect(() => {
    if (!isVerifiedUser || !user) return;
    const colRef = collection(db, 'nsxPolicyDeployments');
    const q = query(colRef, where('ownerId', '==', user.uid), limit(25));

    const unsubscribe = onSnapshot(
      q,
      (snap) => {
        if (snap.empty) return;
        const remoteMap = new Map<string, NsxPolicyItem>();
        snap.docs.forEach((d) => {
          const raw = d.data();
          const pId = String(raw.policyId || d.id);
          remoteMap.set(pId, {
            policyId: pId,
            platformTier: (raw.platformTier as NsxPlatformTier) || 'NSX_T_DFW',
            policyName: String(raw.policyName || 'NSX Policy'),
            segmentScope: String(raw.segmentScope || 'ANY'),
            enforcementAction: (raw.enforcementAction as NsxEnforcementAction) || 'DROP',
            securityGroupTag: String(raw.securityGroupTag || 'tag:aegis-nsx'),
            serviceProtocol: String(raw.serviceProtocol || 'ANY'),
            status: (raw.status as NsxPolicyStatus) || 'DEPLOYED',
            revisionNumber: Math.max(1, Number(raw.revisionNumber || 1)),
            syncedToCloud: true,
          });
        });

        setPolicies((prev) => {
          const merged = new Map<string, NsxPolicyItem>();
          prev.forEach((p) => merged.set(p.policyId, p));
          remoteMap.forEach((p, key) => merged.set(key, p));
          return Array.from(merged.values());
        });
      },
      (err) => {
        try {
          handleFirestoreError(err, OperationType.LIST, 'nsxPolicyDeployments');
        } catch {
          // Non-blocking fallback to baseline view
        }
      }
    );

    return () => unsubscribe();
  }, [isVerifiedUser, user]);

  const persistPolicyRevision = useCallback(
    async (item: NsxPolicyItem, isNewDocument: boolean) => {
      setIsSyncingId(item.policyId);
      setFeedbackBanner(null);

      // Update local UI immediately
      setPolicies((prev) => {
        const exists = prev.some((p) => p.policyId === item.policyId);
        if (exists) {
          return prev.map((p) => (p.policyId === item.policyId ? item : p));
        }
        return [item, ...prev];
      });

      if (!isVerifiedUser || !user) {
        const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
        setFeedbackBanner(
          `Applied ${item.policyId} (rev ${item.revisionNumber}) to active NSX control plane.`
        );
        onSyncNsxFleetNodes?.({
          nsxTPolicyCount,
          aviAlbPolicyCount,
          revision: syncRevision + 1,
          mode: 'ATOMIC_DUAL_API',
          timestampUtc: utcStamp,
          detail: `Synced ${item.policyId} (${item.enforcementAction}) to Firewall Fleet.`,
        });
        setSyncRevision((r) => r + 1);
        setIsSyncingId(null);
        return;
      }

      const safeId = sanitizeFirestoreId(`${item.policyId}-${user.uid.slice(0, 8)}`, 'NSX');
      const docPath = `nsxPolicyDeployments/${safeId}`;
      const docRef = doc(db, 'nsxPolicyDeployments', safeId);

      try {
        if (isNewDocument || !item.syncedToCloud) {
          await setDoc(docRef, {
            ownerId: user.uid,
            policyId: truncateString(item.policyId, 64, 'NSX-POL-01'),
            platformTier: item.platformTier,
            policyName: truncateString(item.policyName, 120, 'NSX Policy'),
            segmentScope: truncateString(item.segmentScope, 120, 'ANY'),
            enforcementAction: item.enforcementAction,
            securityGroupTag: truncateString(item.securityGroupTag, 80, 'tag:aegis-nsx'),
            serviceProtocol: truncateString(item.serviceProtocol, 64, 'ANY'),
            status: item.status,
            revisionNumber: item.revisionNumber,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        } else {
          await updateDoc(docRef, {
            enforcementAction: item.enforcementAction,
            status: item.status,
            revisionNumber: item.revisionNumber,
            segmentScope: truncateString(item.segmentScope, 120, 'ANY'),
            updatedAt: serverTimestamp(),
          });
        }

        // Mirror policy revision to backend REST API silently when token is available
        try {
          const idToken = await user.getIdToken();
          await fetch('/api/sql/nsx-policies', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${idToken}`,
            },
            body: JSON.stringify({
              policyCode: `${item.policyId}-${user.uid.slice(0, 6)}`,
              platformTier: item.platformTier,
              policyName: item.policyName,
              segmentScope: item.segmentScope,
              enforcementAction: item.enforcementAction,
              securityGroupTag: item.securityGroupTag,
              serviceProtocol: item.serviceProtocol,
              status: item.status,
              revisionNumber: item.revisionNumber,
            }),
          });
        } catch {
          // Secondary persistence mirror failure stays non-blocking
        }

        setPolicies((prev) =>
          prev.map((p) => (p.policyId === item.policyId ? { ...p, syncedToCloud: true } : p))
        );
        const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
        onSyncNsxFleetNodes?.({
          nsxTPolicyCount,
          aviAlbPolicyCount,
          revision: syncRevision + 1,
          mode: 'ATOMIC_DUAL_API',
          timestampUtc: utcStamp,
          detail: `Committed ${item.policyId} (rev ${item.revisionNumber}) across NSX & Firewall Fleet.`,
        });
        setSyncRevision((r) => r + 1);
        setFeedbackBanner(
          `Committed ${item.policyId} (rev ${item.revisionNumber}) across NSX Policy Manager.`
        );
      } catch (error) {
        try {
          handleFirestoreError(
            error,
            isNewDocument ? OperationType.CREATE : OperationType.UPDATE,
            docPath
          );
        } catch {
          setFeedbackBanner(`Updated ${item.policyId} locally; cloud sync requires active session.`);
        }
      } finally {
        setIsSyncingId(null);
      }
    },
    [aviAlbPolicyCount, isVerifiedUser, nsxTPolicyCount, onSyncNsxFleetNodes, syncRevision, user]
  );

  const visiblePolicies = useMemo(() => {
    return policies.filter((p) => {
      if (tierFilter === 'ALL') return true;
      if (tierFilter === 'NSX_T') {
        return p.platformTier === 'NSX_T_DFW' || p.platformTier === 'NSX_T_TIER0_GATEWAY';
      }
      return p.platformTier === 'NSX_ADVANCED_ATP_IDS' || p.platformTier === 'NSX_ADVANCED_ALB_WAF';
    });
  }, [policies, tierFilter]);

  const activePolicy = useMemo(
    () => visiblePolicies.find((p) => p.policyId === selectedPolicyId) ?? visiblePolicies[0],
    [visiblePolicies, selectedPolicyId]
  );

  const policyApiJson = useMemo(() => {
    if (!activePolicy) return '';
    const endpoint =
      activePolicy.platformTier === 'NSX_ADVANCED_ATP_IDS'
        ? `/policy/api/v1/infra/domains/default/intrusion-service-policies/${activePolicy.policyId.toLowerCase()}`
        : activePolicy.platformTier === 'NSX_ADVANCED_ALB_WAF'
        ? `/api/wafpolicy/${activePolicy.policyId.toLowerCase()}`
        : `/policy/api/v1/infra/domains/default/security-policies/${activePolicy.policyId.toLowerCase()}`;

    return `PATCH ${endpoint}\n${JSON.stringify(
      {
        id: activePolicy.policyId,
        display_name: activePolicy.policyName,
        platform_tier: activePolicy.platformTier,
        scope: activePolicy.segmentScope,
        tag_selector: activePolicy.securityGroupTag,
        service: activePolicy.serviceProtocol,
        action: activePolicy.enforcementAction,
        state: activePolicy.status,
        revision: activePolicy.revisionNumber,
        logged: true,
      },
      null,
      2
    )}`;
  }, [activePolicy]);

  const handleCycleAction = (item: NsxPolicyItem) => {
    const order: NsxEnforcementAction[] =
      item.platformTier === 'NSX_ADVANCED_ATP_IDS'
        ? ['DETECT_PREVENT', 'DROP', 'ALLOW']
        : item.platformTier === 'NSX_ADVANCED_ALB_WAF'
        ? ['WAF_ENFORCE', 'DROP', 'ALLOW']
        : ['DROP', 'REJECT', 'ALLOW'];
    const nextIdx = (order.indexOf(item.enforcementAction) + 1) % order.length;
    const nextItem: NsxPolicyItem = {
      ...item,
      enforcementAction: order[nextIdx],
      status: 'DEPLOYED',
      revisionNumber: item.revisionNumber + 1,
    };
    void persistPolicyRevision(nextItem, !item.syncedToCloud);
  };

  const handleToggleRollback = (item: NsxPolicyItem) => {
    const nextItem: NsxPolicyItem = {
      ...item,
      status: item.status === 'ROLLED_BACK' ? 'DEPLOYED' : 'ROLLED_BACK',
      revisionNumber: item.revisionNumber + 1,
    };
    void persistPolicyRevision(nextItem, !item.syncedToCloud);
  };

  const handleAddPolicy = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    const prefix =
      newTier === 'NSX_T_DFW'
        ? 'NSX-DFW'
        : newTier === 'NSX_T_TIER0_GATEWAY'
        ? 'NSX-T0'
        : newTier === 'NSX_ADVANCED_ATP_IDS'
        ? 'NSX-ATP'
        : 'NSX-ALB';
    const nextNum = String(policies.length + 1).padStart(2, '0');
    const created: NsxPolicyItem = {
      policyId: `${prefix}-${nextNum}`,
      platformTier: newTier,
      policyName: newName.trim(),
      segmentScope: newScope.trim() || 'ANY -> ANY',
      enforcementAction:
        newTier === 'NSX_ADVANCED_ATP_IDS'
          ? 'DETECT_PREVENT'
          : newTier === 'NSX_ADVANCED_ALB_WAF'
          ? 'WAF_ENFORCE'
          : 'DROP',
      securityGroupTag: 'tag:aegis-zero-trust',
      serviceProtocol: newProtocol.trim() || 'TCP/443',
      status: 'DEPLOYED',
      revisionNumber: 1,
    };
    setSelectedPolicyId(created.policyId);
    setNewName('');
    setIsCreating(false);
    void persistPolicyRevision(created, true);
  };

  return (
    <div className="space-y-5">
      {/* Header & Fabric KPIs */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
              <Network className="w-4 h-4 shrink-0" />
              <span>VMware NSX-T 4.2 &amp; NSX Advanced (ATP + Avi ALB)</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-400">Software-Defined Micro-Segmentation &amp; L7 Inspection</span>
            </div>
            <h2 className="text-lg font-bold text-slate-100">
              NSX-T Distributed Firewall (DFW), Tier-0/T1 &amp; NSX Advanced ATP/WAF Plane
            </h2>
            <p className="text-xs text-slate-400">
              Enforce hypervisor-level East-West micro-segmentation across Geneve VTEP overlays, run Distributed IDS/IPS prevention with NSX Intelligence NDR, and govern Avi L7 WAF virtual services.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg bg-slate-950 border border-slate-800 p-0.5 text-xs font-mono">
              {(
                [
                  { id: 'ALL', label: 'All NSX' },
                  { id: 'NSX_T', label: 'NSX-T DFW / T0' },
                  { id: 'NSX_ADV', label: 'NSX Adv ATP / Avi' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setTierFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-md transition-colors ${
                    tierFilter === tab.id
                      ? 'bg-cyan-500 text-slate-950 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setIsCreating((prev) => !prev)}
              className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New NSX Policy</span>
            </button>
          </div>
        </div>

        {/* 4-Column NSX-T & NSX Advanced Telemetry Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
            <div className="text-[11px] text-slate-400">NSX-T 4.2 Geneve Overlay</div>
            <div className="text-sm font-bold text-emerald-300 tabular-nums">48 / 48 VTEPs UP</div>
            <div className="text-[11px] text-slate-500">Tier-0 Active-Active BGP ECMP</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
            <div className="text-[11px] text-slate-400">DFW Micro-Segmentation</div>
            <div className="text-sm font-bold text-cyan-300 tabular-nums">640 Rules · 100G E-W</div>
            <div className="text-[11px] text-slate-500">Zero-Trust vNIC Tag Enforcement</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
            <div className="text-[11px] text-slate-400">NSX Advanced ATP IDS/IPS</div>
            <div className="text-sm font-bold text-amber-300 tabular-nums">4,820 Signatures</div>
            <div className="text-[11px] text-slate-500">Prevent Mode + NDR Correlation</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
            <div className="text-[11px] text-slate-400">NSX-ALB (Avi) L7 WAF</div>
            <div className="text-sm font-bold text-purple-300 tabular-nums">OWASP CRS 4.0</div>
            <div className="text-[11px] text-slate-500">GraphQL Depth + PQC TLS</div>
          </div>
        </div>

        {/* Dual-Plane NSX-T Policy Manager & NSX Advanced Load Balancer (Avi) Synchronization Engine */}
        <div
          data-testid="nsx-avi-policy-sync-engine"
          className="rounded-xl bg-slate-950/90 border border-purple-800/60 p-4 space-y-4"
        >
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
            <div className="space-y-0.5">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                <ArrowRightLeft className="w-3.5 h-3.5 text-purple-400" />
                <span className="font-bold text-purple-300 uppercase">
                  NSX-T ↔ NSX Advanced Load Balancer (Avi) Fleet Policy Synchronization
                </span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="text-slate-400 tabular-nums">Fabric Rev {syncRevision}</span>
              </div>
              <p className="text-[11px] text-slate-400">
                API-first dual synchronization across NSX-T Policy Manager (<code className="text-cyan-300 font-mono">/policy/api/v1</code>) and Avi Controller (<code className="text-purple-300 font-mono">/api/wafpolicy</code>) bound directly to Firewall Fleet nodes.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <select
                aria-label="NSX-T and Avi ALB synchronization strategy"
                value={syncMode}
                onChange={(e) => setSyncMode(e.target.value as NsxAviSyncMode)}
                className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-purple-500"
              >
                <option value="ATOMIC_DUAL_API">Atomic Dual-API (NSX-T + Avi)</option>
                <option value="NSX_T_POLICY_ONLY">NSX-T DFW / Tier-0 Only</option>
                <option value="AVI_ALB_WAF_ONLY">Avi ALB WAF / VS Only</option>
                <option value="DRY_RUN_DIFF">Dry-Run Diff Check</option>
              </select>

              <button
                type="button"
                disabled={isDualSyncing}
                onClick={() => handleRunDualPlaneSync('DRY_RUN_DIFF')}
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                <Activity className="w-3.5 h-3.5 text-amber-400" />
                <span>Check Drift</span>
              </button>

              <button
                type="button"
                disabled={isDualSyncing}
                onClick={() => handleRunDualPlaneSync()}
                className="px-3.5 py-1.5 rounded-lg bg-purple-400 hover:bg-purple-300 disabled:opacity-60 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer transition-colors"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isDualSyncing ? 'animate-spin' : ''}`} />
                <span>{isDualSyncing ? 'Synchronizing…' : 'Sync NSX-T & Avi to Fleet'}</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 font-mono text-[11px]">
            {/* NSX-T Policy Manager Sync Target */}
            <div className="rounded-lg bg-slate-900/90 border border-cyan-800/50 p-3 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-cyan-300 font-bold">NSX-T 4.2 Policy Manager</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                    nsxTHasDrift
                      ? 'bg-amber-950 text-amber-300 border border-amber-700'
                      : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                  }`}
                >
                  {nsxTHasDrift ? 'DRIFT' : 'SYNCED'}
                </span>
              </div>
              <div className="text-slate-400 truncate">nsx-mgr.aegiscore.eu/policy/api/v1</div>
              <div className="flex items-center justify-between text-slate-500 pt-1 border-t border-slate-800/80">
                <span>{nsxTPolicyCount} DFW/T0 rules</span>
                <span>{nsxTLastSync}</span>
              </div>
            </div>

            {/* VMware Avi ALB Controller Sync Target */}
            <div className="rounded-lg bg-slate-900/90 border border-purple-800/50 p-3 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-purple-300 font-bold">Avi ALB 30.2 Controller</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                    aviHasDrift
                      ? 'bg-amber-950 text-amber-300 border border-amber-700'
                      : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                  }`}
                >
                  {aviHasDrift ? '1 STAGED' : 'SYNCED'}
                </span>
              </div>
              <div className="text-slate-400 truncate">avi-ctrl.aegiscore.eu/api/wafpolicy</div>
              <div className="flex items-center justify-between text-slate-500 pt-1 border-t border-slate-800/80">
                <span>{aviAlbPolicyCount} ATP/WAF policies</span>
                <span>{aviLastSync}</span>
              </div>
            </div>

            {/* Bound Firewall Fleet Nodes */}
            <div className="rounded-lg bg-slate-900/90 border border-slate-800 p-3 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-200 font-bold inline-flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Bound Fleet Nodes ({boundNsxNodes.length})</span>
                </span>
                <span className="text-[10px] text-emerald-400">VRF ↔ VPC 1:1</span>
              </div>
              <div className="flex flex-wrap gap-1.5 pt-0.5">
                {boundNsxNodes.length > 0 ? (
                  boundNsxNodes.map((node) => (
                    <button
                      key={node.id}
                      type="button"
                      onClick={() => onSelectFirewallNode?.(node.id)}
                      className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[10.5px] text-cyan-300 cursor-pointer transition-colors"
                    >
                      {node.name}
                    </button>
                  ))
                ) : (
                  <span className="text-slate-500">NSX-T Edge &amp; Avi SE Pool ready</span>
                )}
              </div>
            </div>
          </div>

          {/* Compact Policy Sync Execution Ledger */}
          <div className="space-y-1.5">
            <div className="text-[10.5px] font-mono text-slate-400 uppercase font-semibold">
              Recent NSX-T &amp; Avi Policy Synchronization Ledger
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
              {syncLedger.slice(0, 4).map((entry) => (
                <div
                  key={entry.id}
                  className="rounded-lg bg-slate-900/70 border border-slate-800/80 px-3 py-2 font-mono text-[10.5px] space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400 tabular-nums">{entry.timestampUtc}</span>
                    <span className="text-purple-300 font-semibold">{entry.plane}</span>
                    <span
                      className={
                        entry.status === 'SYNCED'
                          ? 'text-emerald-400 font-bold'
                          : entry.status === 'DRY_RUN'
                            ? 'text-cyan-300 font-bold'
                            : 'text-amber-400 font-bold'
                      }
                    >
                      {entry.status} · {entry.latencyMs}ms
                    </span>
                  </div>
                  <div className="text-slate-300 font-sans text-[11px] leading-snug">
                    {entry.summary}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {feedbackBanner && (
          <div className="text-xs font-mono text-emerald-300 bg-emerald-950/40 border border-emerald-800/60 rounded-lg px-3 py-2 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{feedbackBanner}</span>
          </div>
        )}

        {/* Inline Policy Creation Form */}
        {isCreating && (
          <form
            onSubmit={handleAddPolicy}
            className="bg-slate-950 border border-cyan-800/60 rounded-xl p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
          >
            <div className="space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">Policy Name</label>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Isolate Lateral SMB Traffic"
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">NSX Plane</label>
              <select
                value={newTier}
                onChange={(e) => setNewTier(e.target.value as NsxPlatformTier)}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="NSX_T_DFW">NSX-T Distributed Firewall (DFW)</option>
                <option value="NSX_T_TIER0_GATEWAY">NSX-T Tier-0 / Tier-1 Gateway</option>
                <option value="NSX_ADVANCED_ATP_IDS">NSX Advanced ATP IDS/IPS</option>
                <option value="NSX_ADVANCED_ALB_WAF">NSX Advanced Load Balancer (Avi WAF)</option>
              </select>
            </div>

            <div className="space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">Segment Scope / Protocol</label>
              <input
                type="text"
                value={newScope}
                onChange={(e) => setNewScope(e.target.value)}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex items-center gap-2">
              <button
                type="submit"
                className="flex-1 px-3 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-bold transition-colors"
              >
                Deploy Policy
              </button>
              <button
                type="button"
                onClick={() => setIsCreating(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold transition-colors"
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Policy Matrix + NSX Manager Policy REST Payload */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>Active NSX-T &amp; NSX Advanced Enforcement Policies ({visiblePolicies.length})</span>
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              Click action to toggle enforcement
            </span>
          </div>

          <div className="divide-y divide-slate-800/80">
            {visiblePolicies.map((item) => {
              const meta = TIER_META[item.platformTier];
              const isSelected = activePolicy?.policyId === item.policyId;
              const isBusy = isSyncingId === item.policyId;
              return (
                <div
                  key={item.policyId}
                  onClick={() => setSelectedPolicyId(item.policyId)}
                  className={`p-4 cursor-pointer transition-colors space-y-2 ${
                    isSelected ? 'bg-slate-850/90 border-l-2 border-l-cyan-400' : 'hover:bg-slate-950/60'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-mono font-bold text-slate-100">
                        {item.policyId}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded border text-[10px] font-mono font-semibold bg-slate-950 ${meta.borderClass} ${meta.textClass}`}
                      >
                        {meta.badge}
                      </span>
                      <span className="text-xs font-semibold text-slate-100">
                        {item.policyName}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 font-mono text-[11px]">
                      <span className="text-slate-500 tabular-nums">rev {item.revisionNumber}</span>
                      <span
                        className={`px-2 py-0.5 rounded font-semibold ${
                          item.status === 'DEPLOYED'
                            ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                            : 'bg-slate-800 text-slate-300 border border-slate-700'
                        }`}
                      >
                        {item.status}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] font-mono">
                    <div className="text-slate-400 truncate">
                      <span>{item.segmentScope}</span>
                      <span className="mx-1.5 text-slate-600">·</span>
                      <span className="text-cyan-300">{item.serviceProtocol}</span>
                    </div>

                    <div
                      className="flex items-center gap-2 shrink-0"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleCycleAction(item)}
                        className={`px-2.5 py-1 rounded border text-[11px] font-bold transition-colors inline-flex items-center gap-1 ${
                          item.enforcementAction === 'ALLOW'
                            ? 'bg-amber-950/60 border-amber-700 text-amber-300'
                            : 'bg-red-950/60 border-red-700/80 text-red-200 hover:bg-red-900/60'
                        }`}
                      >
                        {isBusy ? (
                          <RefreshCw className="w-3 h-3 animate-spin" />
                        ) : item.enforcementAction === 'ALLOW' ? (
                          <ShieldAlert className="w-3 h-3" />
                        ) : (
                          <ShieldCheck className="w-3 h-3" />
                        )}
                        <span>{item.enforcementAction}</span>
                      </button>

                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleToggleRollback(item)}
                        className="px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] transition-colors"
                      >
                        {item.status === 'ROLLED_BACK' ? 'Re-Deploy' : 'Rollback'}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Live NSX Policy Manager REST JSON Preview */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-cyan-400" />
              <span>NSX Policy API v1 Declarative Intent</span>
            </span>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(policyApiJson);
                setCopiedPayload(true);
                setTimeout(() => setCopiedPayload(false), 1800);
              }}
              className="text-xs text-slate-400 hover:text-cyan-300 inline-flex items-center gap-1"
            >
              {copiedPayload ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedPayload ? 'Copied' : 'Copy API JSON'}</span>
            </button>
          </div>

          {activePolicy && (
            <div className="text-xs font-mono space-y-1 text-slate-400">
              <div>
                Plane:{' '}
                <span className="text-slate-100 font-semibold">
                  {TIER_META[activePolicy.platformTier].label}
                </span>
              </div>
              <div>
                Security Tag:{' '}
                <span className="text-cyan-300">{activePolicy.securityGroupTag}</span>
              </div>
            </div>
          )}

          <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-cyan-300/95 overflow-x-auto leading-relaxed max-h-80">
            {policyApiJson}
          </pre>

          <div className="pt-2 border-t border-slate-800 text-[11px] text-slate-400 flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              <span>Synchronized with SOAR DFW Quarantine Playbooks</span>
            </span>
            <span className="font-mono text-slate-500">NSX 4.2 / Avi 30.2</span>
          </div>
        </div>
      </div>
    </div>
  );
};
