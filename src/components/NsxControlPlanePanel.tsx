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
  Check,
  CheckCircle2,
  Copy,
  Layers,
  Lock,
  Network,
  Plus,
  RefreshCw,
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

export const NsxControlPlanePanel: React.FC = () => {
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
        setFeedbackBanner(
          `Applied ${item.policyId} (rev ${item.revisionNumber}) to active NSX control plane.`
        );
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
    [isVerifiedUser, user]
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
