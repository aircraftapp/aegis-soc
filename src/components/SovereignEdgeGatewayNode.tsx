import React, { useEffect, useMemo, useRef, useState, useCallback } from 'react';
import * as d3 from 'd3';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  ShieldCheck,
  ShieldAlert,
  Cpu,
  Lock,
  Unlock,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  Database,
  Radio,
  LogIn,
  KeyRound,
  Activity,
  RotateCcw,
} from 'lucide-react';
import {
  db,
  OperationType,
  handleFirestoreError,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import { useFirebase } from '../context/FirebaseContext';

export type HardwareIntegrityStatus =
  | 'VERIFIED_TPM2'
  | 'PCR_DRIFT_WARN'
  | 'TAMPER_QUARANTINED'
  | 'ATTESTING';

export interface SovereignEdgeGatewayRecord {
  gatewayId: string;
  ownerId: string;
  nodeName: string;
  region: string;
  trustScore: number;
  hardwareIntegrityStatus: HardwareIntegrityStatus;
  tpmPcrDigest: string;
  firmwareVersion: string;
  pqcCipherSuite: string;
  secureBootEnabled: boolean;
  chassisTamperSealed: boolean;
  lastAttestationNote: string;
  updatedAtLabel: string;
  persistedInFirestore: boolean;
}

const DEFAULT_GATEWAY_ID = 'seg-paris-pa4-01';

const DEFAULT_GATEWAY_STATE: SovereignEdgeGatewayRecord = {
  gatewayId: DEFAULT_GATEWAY_ID,
  ownerId: 'local-preview',
  nodeName: 'Sovereign Edge Gateway (PA4-EU-Core)',
  region: 'Paris PA4 · Equinix Sovereign Enclave',
  trustScore: 98,
  hardwareIntegrityStatus: 'VERIFIED_TPM2',
  tpmPcrDigest: 'sha256:9f4e2a8c7b110d4e6a3f82c1e95b7042a6c8e3d10b49f2a7',
  firmwareVersion: 'AegisOS-BSD-7.6-PQC-2026.12',
  pqcCipherSuite: 'ML-KEM-768 + AES-256-GCM',
  secureBootEnabled: true,
  chassisTamperSealed: true,
  lastAttestationNote:
    'TPM 2.0 PCR0–PCR7 measurements verified against signed SecNumCloud root-of-trust.',
  updatedAtLabel: 'Local baseline (not synced)',
  persistedInFirestore: false,
};

function generatePcrDigest(prefix: string): string {
  const alphabet = '0123456789abcdef';
  let hash = '';
  const seed = `${prefix}-${Date.now()}`;
  let acc = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    acc ^= seed.charCodeAt(i);
    acc = Math.imul(acc, 16777619);
  }
  for (let i = 0; i < 48; i += 1) {
    acc ^= (acc << 13) ^ (i * 2654435761);
    hash += alphabet[Math.abs(acc) % 16];
  }
  return `sha256:${hash}`;
}

function formatFirestoreTimestamp(value: unknown): string {
  if (value instanceof Timestamp) {
    return value.toDate().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }
  return new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

const STATUS_META: Record<
  HardwareIntegrityStatus,
  {
    label: string;
    shortLabel: string;
    colorHex: string;
    textClass: string;
    borderClass: string;
    bgClass: string;
  }
> = {
  VERIFIED_TPM2: {
    label: 'VERIFIED · TPM 2.0 SEALED',
    shortLabel: 'VERIFIED',
    colorHex: '#10b981',
    textClass: 'text-emerald-300',
    borderClass: 'border-emerald-500/40',
    bgClass: 'bg-emerald-950/50',
  },
  ATTESTING: {
    label: 'ATTESTING · PCR QUOTE IN FLIGHT',
    shortLabel: 'ATTESTING',
    colorHex: '#06b6d4',
    textClass: 'text-cyan-300',
    borderClass: 'border-cyan-500/40',
    bgClass: 'bg-cyan-950/50',
  },
  PCR_DRIFT_WARN: {
    label: 'DRIFT WARNING · PCR MISMATCH',
    shortLabel: 'PCR DRIFT',
    colorHex: '#f59e0b',
    textClass: 'text-amber-300',
    borderClass: 'border-amber-500/40',
    bgClass: 'bg-amber-950/50',
  },
  TAMPER_QUARANTINED: {
    label: 'QUARANTINED · CHASSIS TAMPER',
    shortLabel: 'QUARANTINED',
    colorHex: '#ef4444',
    textClass: 'text-red-300',
    borderClass: 'border-red-500/40',
    bgClass: 'bg-red-950/50',
  },
};

export const SovereignEdgeGatewayNode: React.FC = () => {
  const { user, authReady, isSigningIn, signInWithGoogle } = useFirebase();
  const [gateway, setGateway] = useState<SovereignEdgeGatewayRecord>(DEFAULT_GATEWAY_STATE);
  const [hasFirestoreDoc, setHasFirestoreDoc] = useState(false);
  const [isMutating, setIsMutating] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [manualTrustDraft, setManualTrustDraft] = useState<number>(DEFAULT_GATEWAY_STATE.trustScore);
  const [auditTrail, setAuditTrail] = useState<
    Array<{ ts: string; action: string; score: number; status: HardwareIntegrityStatus; persisted: boolean }>
  >([
    {
      ts: 'Boot Baseline',
      action: 'Initial TPM 2.0 Secure Boot PCR0–7 verification passed',
      score: 98,
      status: 'VERIFIED_TPM2',
      persisted: false,
    },
  ]);

  const gaugeSvgRef = useRef<SVGSVGElement | null>(null);

  const isAuthenticatedVerified = Boolean(authReady && user && user.emailVerified);
  const userDocId = useMemo(() => {
    if (!user) return DEFAULT_GATEWAY_ID;
    return sanitizeFirestoreId(`seg-pa4-${user.uid.slice(0, 14)}`, 'seg-pa4');
  }, [user]);

  // Live Firestore real-time subscription (only when verified user is signed in; never auto-writes)
  useEffect(() => {
    if (!isAuthenticatedVerified || !user) {
      setHasFirestoreDoc(false);
      return;
    }

    const colRef = collection(db, 'sovereignEdgeGateways');
    const q = query(colRef, where('ownerId', '==', user.uid), limit(5));

    const unsubscribe = onSnapshot(
      q,
      (snapshot) => {
        setSyncError(null);
        if (snapshot.empty) {
          setHasFirestoreDoc(false);
          setGateway((prev) => ({
            ...prev,
            gatewayId: userDocId,
            ownerId: user.uid,
            persistedInFirestore: false,
          }));
          return;
        }

        const primaryDoc =
          snapshot.docs.find((d) => d.id === userDocId) ?? snapshot.docs[0];
        const data = primaryDoc.data();
        const statusRaw = String(data.hardwareIntegrityStatus || 'VERIFIED_TPM2');
        const safeStatus: HardwareIntegrityStatus =
          statusRaw === 'PCR_DRIFT_WARN' ||
          statusRaw === 'TAMPER_QUARANTINED' ||
          statusRaw === 'ATTESTING'
            ? statusRaw
            : 'VERIFIED_TPM2';
        const scoreVal = Math.max(0, Math.min(100, Math.round(Number(data.trustScore ?? 98))));

        const syncedRecord: SovereignEdgeGatewayRecord = {
          gatewayId: String(data.gatewayId || primaryDoc.id),
          ownerId: String(data.ownerId || user.uid),
          nodeName: String(data.nodeName || DEFAULT_GATEWAY_STATE.nodeName),
          region: String(data.region || DEFAULT_GATEWAY_STATE.region),
          trustScore: scoreVal,
          hardwareIntegrityStatus: safeStatus,
          tpmPcrDigest: String(data.tpmPcrDigest || DEFAULT_GATEWAY_STATE.tpmPcrDigest),
          firmwareVersion: String(data.firmwareVersion || DEFAULT_GATEWAY_STATE.firmwareVersion),
          pqcCipherSuite: String(data.pqcCipherSuite || DEFAULT_GATEWAY_STATE.pqcCipherSuite),
          secureBootEnabled: Boolean(data.secureBootEnabled),
          chassisTamperSealed: Boolean(data.chassisTamperSealed),
          lastAttestationNote: String(
            data.lastAttestationNote || DEFAULT_GATEWAY_STATE.lastAttestationNote
          ),
          updatedAtLabel: formatFirestoreTimestamp(data.updatedAt),
          persistedInFirestore: true,
        };

        setHasFirestoreDoc(true);
        setGateway(syncedRecord);
        setManualTrustDraft(scoreVal);
      },
      (error) => {
        try {
          handleFirestoreError(error, OperationType.LIST, 'sovereignEdgeGateways');
        } catch (wrapped) {
          setSyncError(
            wrapped instanceof Error
              ? 'Firestore telemetry stream rejected by rules or network. Verify sign-in session.'
              : 'Unable to subscribe to Sovereign Edge Gateway telemetry.'
          );
        }
      }
    );

    return () => unsubscribe();
  }, [isAuthenticatedVerified, user, userDocId]);

  // Persist mutation to Firestore (or update local preview state cleanly if signed out)
  const commitGatewayState = useCallback(
    async (
      nextPatch: Partial<SovereignEdgeGatewayRecord>,
      auditLabel: string
    ) => {
      setIsMutating(true);
      setSyncError(null);
      setSyncMessage(null);

      const merged: SovereignEdgeGatewayRecord = {
        ...gateway,
        ...nextPatch,
        gatewayId: isAuthenticatedVerified && user ? userDocId : gateway.gatewayId,
        ownerId: isAuthenticatedVerified && user ? user.uid : 'local-preview',
        trustScore: Math.max(0, Math.min(100, Math.round(nextPatch.trustScore ?? gateway.trustScore))),
        updatedAtLabel: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      };

      // Optimistic local state update
      setGateway(merged);
      setManualTrustDraft(merged.trustScore);

      if (!isAuthenticatedVerified || !user) {
        setAuditTrail((prev) => [
          {
            ts: merged.updatedAtLabel.slice(11, 19) + ' UTC',
            action: auditLabel,
            score: merged.trustScore,
            status: merged.hardwareIntegrityStatus,
            persisted: false,
          },
          ...prev.slice(0, 5),
        ]);
        setSyncMessage('Updated locally. Sign in with Google to persist to Firestore.');
        setIsMutating(false);
        return;
      }

      const safeGatewayId = sanitizeFirestoreId(userDocId, 'seg-pa4');
      const docPath = `sovereignEdgeGateways/${safeGatewayId}`;
      const docRef = doc(db, 'sovereignEdgeGateways', safeGatewayId);

      try {
        if (!hasFirestoreDoc) {
          await setDoc(docRef, {
            ownerId: user.uid,
            gatewayId: safeGatewayId,
            nodeName: truncateString(merged.nodeName, 120, DEFAULT_GATEWAY_STATE.nodeName),
            region: truncateString(merged.region, 80, DEFAULT_GATEWAY_STATE.region),
            trustScore: merged.trustScore,
            hardwareIntegrityStatus: merged.hardwareIntegrityStatus,
            tpmPcrDigest: truncateString(merged.tpmPcrDigest, 128, DEFAULT_GATEWAY_STATE.tpmPcrDigest),
            firmwareVersion: truncateString(
              merged.firmwareVersion,
              64,
              DEFAULT_GATEWAY_STATE.firmwareVersion
            ),
            pqcCipherSuite: truncateString(
              merged.pqcCipherSuite,
              80,
              DEFAULT_GATEWAY_STATE.pqcCipherSuite
            ),
            secureBootEnabled: Boolean(merged.secureBootEnabled),
            chassisTamperSealed: Boolean(merged.chassisTamperSealed),
            lastAttestationNote: truncateString(
              merged.lastAttestationNote,
              300,
              DEFAULT_GATEWAY_STATE.lastAttestationNote
            ),
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
          setHasFirestoreDoc(true);
        } else {
          await updateDoc(docRef, {
            trustScore: merged.trustScore,
            hardwareIntegrityStatus: merged.hardwareIntegrityStatus,
            tpmPcrDigest: truncateString(merged.tpmPcrDigest, 128, DEFAULT_GATEWAY_STATE.tpmPcrDigest),
            firmwareVersion: truncateString(
              merged.firmwareVersion,
              64,
              DEFAULT_GATEWAY_STATE.firmwareVersion
            ),
            pqcCipherSuite: truncateString(
              merged.pqcCipherSuite,
              80,
              DEFAULT_GATEWAY_STATE.pqcCipherSuite
            ),
            secureBootEnabled: Boolean(merged.secureBootEnabled),
            chassisTamperSealed: Boolean(merged.chassisTamperSealed),
            lastAttestationNote: truncateString(
              merged.lastAttestationNote,
              300,
              DEFAULT_GATEWAY_STATE.lastAttestationNote
            ),
            updatedAt: serverTimestamp(),
          });
        }

        setAuditTrail((prev) => [
          {
            ts: merged.updatedAtLabel.slice(11, 19) + ' UTC',
            action: auditLabel,
            score: merged.trustScore,
            status: merged.hardwareIntegrityStatus,
            persisted: true,
          },
          ...prev.slice(0, 5),
        ]);
        setSyncMessage(`Persisted to Firestore (${docPath})`);
      } catch (error) {
        try {
          handleFirestoreError(
            error,
            hasFirestoreDoc ? OperationType.UPDATE : OperationType.CREATE,
            docPath
          );
        } catch {
          setSyncError(
            'Firestore write failed. Ensure your verified operator account is active and try again.'
          );
        }
      } finally {
        setIsMutating(false);
      }
    },
    [gateway, hasFirestoreDoc, isAuthenticatedVerified, user, userDocId]
  );

  // D3 Radial Trust Score Gauge
  useEffect(() => {
    const svgEl = gaugeSvgRef.current;
    if (!svgEl) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const width = 168;
    const height = 168;
    const radius = 66;
    const thickness = 12;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg.append('g').attr('transform', `translate(${width / 2}, ${height / 2})`);

    const startAngle = -Math.PI * 0.78;
    const endAngle = Math.PI * 0.78;
    const totalArc = endAngle - startAngle;

    const trackArc = d3
      .arc<unknown>()
      .innerRadius(radius - thickness)
      .outerRadius(radius)
      .startAngle(startAngle)
      .endAngle(endAngle)
      .cornerRadius(6);

    g.append('path')
      .attr('d', trackArc({}) || '')
      .attr('fill', '#1e293b');

    // Subtle tick markers at 0, 25, 50, 75, 100
    [0, 25, 50, 75, 100].forEach((tickVal) => {
      const angle = startAngle + (tickVal / 100) * totalArc - Math.PI / 2;
      const r1 = radius + 4;
      const r2 = radius + 9;
      g.append('line')
        .attr('x1', Math.cos(angle) * r1)
        .attr('y1', Math.sin(angle) * r1)
        .attr('x2', Math.cos(angle) * r2)
        .attr('y2', Math.sin(angle) * r2)
        .attr('stroke', '#475569')
        .attr('stroke-width', 1.25);
    });

    const statusMeta = STATUS_META[gateway.hardwareIntegrityStatus];
    const targetAngle = startAngle + (gateway.trustScore / 100) * totalArc;

    const valueArcGen = d3
      .arc<number>()
      .innerRadius(radius - thickness)
      .outerRadius(radius)
      .startAngle(startAngle)
      .endAngle((d) => d)
      .cornerRadius(6);

    const valuePath = g
      .append('path')
      .datum(startAngle)
      .attr('fill', statusMeta.colorHex)
      .attr('d', valueArcGen);

    if (prefersReducedMotion) {
      valuePath.datum(targetAngle).attr('d', valueArcGen);
    } else {
      valuePath
        .transition()
        .duration(650)
        .ease(d3.easeCubicOut)
        .attrTween('d', () => {
          const interp = d3.interpolateNumber(startAngle, targetAngle);
          return (t) => valueArcGen(interp(t)) || '';
        });
    }

    // Center Trust Score readout
    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', -4)
      .attr('fill', '#f8fafc')
      .attr('font-size', '30px')
      .attr('font-weight', '700')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text(`${gateway.trustScore}`);

    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', 16)
      .attr('fill', '#94a3b8')
      .attr('font-size', '10px')
      .attr('font-weight', '600')
      .attr('letter-spacing', '0.08em')
      .text('TRUST SCORE / 100');

    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', 46)
      .attr('fill', statusMeta.colorHex)
      .attr('font-size', '10px')
      .attr('font-weight', '700')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text(statusMeta.shortLabel);
  }, [gateway.trustScore, gateway.hardwareIntegrityStatus]);

  const statusMeta = STATUS_META[gateway.hardwareIntegrityStatus];

  return (
    <section
      aria-label="Sovereign Edge Gateway Real-Time Hardware Integrity"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="font-mono font-semibold text-cyan-400 uppercase tracking-wider">
              Sovereign Edge Gateway Node
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">{gateway.gatewayId}</span>
            <span aria-hidden="true">·</span>
            <span>{gateway.region}</span>
          </div>
          <h3 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Cpu className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>{gateway.nodeName}</span>
          </h3>
        </div>

        {/* Live Firestore Sync Indicator + Auth CTA */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div
            className={`px-3 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-2 ${statusMeta.bgClass} ${statusMeta.borderClass} ${statusMeta.textClass}`}
          >
            {gateway.hardwareIntegrityStatus === 'VERIFIED_TPM2' ? (
              <ShieldCheck className="w-4 h-4 shrink-0" />
            ) : gateway.hardwareIntegrityStatus === 'ATTESTING' ? (
              <RefreshCw className="w-4 h-4 shrink-0 animate-spin" />
            ) : (
              <ShieldAlert className="w-4 h-4 shrink-0" />
            )}
            <span className="font-semibold">{statusMeta.label}</span>
          </div>

          {isAuthenticatedVerified ? (
            <div className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-xs font-mono text-slate-300 flex items-center gap-2">
              <Database
                className={`w-3.5 h-3.5 ${
                  hasFirestoreDoc ? 'text-emerald-400' : 'text-amber-400'
                }`}
              />
              <span>
                {hasFirestoreDoc ? 'Firestore Live Sync' : 'Firestore Ready (Not Registered)'}
              </span>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => void signInWithGoogle()}
              disabled={isSigningIn}
              className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 text-xs font-semibold flex items-center gap-1.5 transition-colors"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>{isSigningIn ? 'Signing In...' : 'Sign In for Firestore Sync'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Main Grid: D3 Gauge + Hardware Attestation Details + Interactive Controls */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: D3 Radial Trust Score Gauge */}
        <div className="xl:col-span-3 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col items-center justify-between">
          <svg
            ref={gaugeSvgRef}
            className="w-44 h-44"
            role="img"
            aria-label={`Sovereign Edge Gateway Trust Score ${gateway.trustScore} out of 100, status ${statusMeta.label}`}
          />

          <div className="w-full pt-3 border-t border-slate-800/80 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="sovereign-trust-slider" className="text-slate-400 font-medium">
                Manual Trust Override
              </label>
              <span className="font-mono font-bold text-slate-100 tabular-nums">
                {manualTrustDraft}/100
              </span>
            </div>
            <input
              id="sovereign-trust-slider"
              type="range"
              min={0}
              max={100}
              value={manualTrustDraft}
              onChange={(e) => setManualTrustDraft(Number(e.target.value))}
              className="w-full accent-cyan-400 cursor-pointer"
            />
            <button
              type="button"
              disabled={isMutating}
              onClick={() => {
                const nextStatus: HardwareIntegrityStatus =
                  manualTrustDraft >= 80
                    ? 'VERIFIED_TPM2'
                    : manualTrustDraft >= 40
                    ? 'PCR_DRIFT_WARN'
                    : 'TAMPER_QUARANTINED';
                void commitGatewayState(
                  {
                    trustScore: manualTrustDraft,
                    hardwareIntegrityStatus: nextStatus,
                    secureBootEnabled: manualTrustDraft >= 40,
                    chassisTamperSealed: manualTrustDraft >= 40,
                    lastAttestationNote: `Operator recalibrated Sovereign Edge Gateway Trust Score to ${manualTrustDraft}/100 (${nextStatus}).`,
                  },
                  `Trust Score calibrated to ${manualTrustDraft}/100`
                );
              }}
              className="w-full py-1.5 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-xs font-semibold text-slate-100 transition-colors"
            >
              {isMutating ? 'Syncing...' : 'Commit Trust Score'}
            </button>
          </div>
        </div>

        {/* Center: Hardware Integrity Telemetry Matrix */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                {gateway.secureBootEnabled ? (
                  <Lock className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Unlock className="w-3.5 h-3.5 text-red-400" />
                )}
                <span>UEFI Secure Boot</span>
              </div>
              <div
                className={`text-xs font-mono font-bold ${
                  gateway.secureBootEnabled ? 'text-emerald-300' : 'text-red-300'
                }`}
              >
                {gateway.secureBootEnabled ? 'ENFORCED (SIGNED)' : 'BYPASSED / ALERT'}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                {gateway.chassisTamperSealed ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
                )}
                <span>Chassis Optical Seal</span>
              </div>
              <div
                className={`text-xs font-mono font-bold ${
                  gateway.chassisTamperSealed ? 'text-emerald-300' : 'text-red-300'
                }`}
              >
                {gateway.chassisTamperSealed ? 'INTACT · ZERO BREACH' : 'OPEN · TAMPER TRIGGERED'}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                <span>PQC Tunnel Cipher</span>
              </div>
              <div className="text-xs font-mono font-semibold text-slate-100 truncate">
                {gateway.pqcCipherSuite}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                <Radio className="w-3.5 h-3.5 text-cyan-400" />
                <span>Measured Firmware</span>
              </div>
              <div className="text-xs font-mono font-semibold text-slate-100 truncate">
                {gateway.firmwareVersion}
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>TPM 2.0 PCR0–PCR7 Composite Digest</span>
                <span className="font-mono text-slate-500 tabular-nums">
                  {gateway.updatedAtLabel}
                </span>
              </div>
              <div className="font-mono text-[11px] text-cyan-300 break-all">
                {gateway.tpmPcrDigest}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400">Latest Attestation Assessment</div>
              <p className="text-xs text-slate-200 leading-relaxed">
                {gateway.lastAttestationNote}
              </p>
            </div>
          </div>
        </div>

        {/* Right: Attestation Controls & Live Audit Log */}
        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          <div className="space-y-2.5">
            <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              <span>Hardware Attestation & Firestore Controls</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <button
                type="button"
                disabled={isMutating}
                onClick={() =>
                  void commitGatewayState(
                    {
                      trustScore: 99,
                      hardwareIntegrityStatus: 'VERIFIED_TPM2',
                      tpmPcrDigest: generatePcrDigest('tpm2-verified'),
                      secureBootEnabled: true,
                      chassisTamperSealed: true,
                      lastAttestationNote:
                        'Fresh TPM 2.0 Quote signed by Sovereign HSM AK; all PCR registers match golden image.',
                    },
                    hasFirestoreDoc
                      ? 'TPM 2.0 Hardware Attestation verified'
                      : 'Registered Sovereign Edge Gateway in Firestore'
                  )
                }
                className="px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 border border-emerald-500/40 text-emerald-300 text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>
                  {isAuthenticatedVerified && !hasFirestoreDoc
                    ? 'Register & Attest Node'
                    : 'Run TPM 2.0 Attestation'}
                </span>
              </button>

              <button
                type="button"
                disabled={isMutating}
                onClick={() =>
                  void commitGatewayState(
                    {
                      trustScore: 56,
                      hardwareIntegrityStatus: 'PCR_DRIFT_WARN',
                      tpmPcrDigest: generatePcrDigest('pcr4-drift'),
                      secureBootEnabled: true,
                      chassisTamperSealed: true,
                      lastAttestationNote:
                        'PCR4 boot-loader measurement deviated from signed baseline. Policy stepped down to restricted ZTNA.',
                    },
                    'Simulated PCR4 firmware drift event'
                  )
                }
                className="px-3 py-2 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 disabled:opacity-50 border border-amber-500/40 text-amber-300 text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Simulate PCR Drift</span>
              </button>

              <button
                type="button"
                disabled={isMutating}
                onClick={() =>
                  void commitGatewayState(
                    {
                      trustScore: 14,
                      hardwareIntegrityStatus: 'TAMPER_QUARANTINED',
                      tpmPcrDigest: generatePcrDigest('chassis-tamper'),
                      secureBootEnabled: false,
                      chassisTamperSealed: false,
                      lastAttestationNote:
                        'CRITICAL: Optical chassis tamper sensor tripped. ML-KEM keys zeroized and BGP sessions withdrawn.',
                    },
                    'Simulated physical chassis tamper quarantine'
                  )
                }
                className="px-3 py-2 rounded-lg bg-red-500/15 hover:bg-red-500/25 disabled:opacity-50 border border-red-500/40 text-red-300 text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Simulate Tamper Alert</span>
              </button>

              <button
                type="button"
                disabled={isMutating}
                onClick={() =>
                  void commitGatewayState(
                    {
                      trustScore: 98,
                      hardwareIntegrityStatus: 'VERIFIED_TPM2',
                      tpmPcrDigest: DEFAULT_GATEWAY_STATE.tpmPcrDigest,
                      secureBootEnabled: true,
                      chassisTamperSealed: true,
                      lastAttestationNote:
                        'Sealed baseline restored after hardware re-inspection and dual-custody HSM re-keying.',
                    },
                    'Restored sealed TPM 2.0 baseline'
                  )
                }
                className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Restore Sealed Baseline</span>
              </button>
            </div>

            {syncMessage && (
              <div className="text-[11px] font-mono text-emerald-300 bg-emerald-950/40 border border-emerald-800/60 rounded-lg px-2.5 py-1.5">
                {syncMessage}
              </div>
            )}

            {syncError && (
              <div className="text-[11px] font-mono text-red-300 bg-red-950/40 border border-red-800/60 rounded-lg px-2.5 py-1.5">
                {syncError}
              </div>
            )}
          </div>

          {/* Compact Real-Time Attestation Ledger */}
          <div className="pt-3 border-t border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-[11px] text-slate-400 font-semibold">
              <span>Attestation Event Stream</span>
              <span className="font-mono text-slate-500">
                {gateway.persistedInFirestore ? 'Firestore Synced' : 'Session Local'}
              </span>
            </div>
            <div className="space-y-1.5 max-h-32 overflow-y-auto pr-1">
              {auditTrail.map((entry, idx) => (
                <div
                  key={`${entry.ts}-${idx}`}
                  className="flex items-center justify-between gap-2 text-[11px] font-mono bg-slate-900 border border-slate-800/80 rounded px-2.5 py-1.5"
                >
                  <div className="truncate text-slate-300" title={entry.action}>
                    <span className="text-slate-500 mr-1.5">{entry.ts}</span>
                    {entry.action}
                  </div>
                  <span
                    className={`shrink-0 font-bold tabular-nums ${
                      entry.score >= 80
                        ? 'text-emerald-400'
                        : entry.score >= 40
                        ? 'text-amber-400'
                        : 'text-red-400'
                    }`}
                  >
                    {entry.score}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
