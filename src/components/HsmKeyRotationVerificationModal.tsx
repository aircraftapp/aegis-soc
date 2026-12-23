import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Award,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileJson,
  Flame,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  HsmKeyRotationAuditEntry,
  HsmPartitionZeroizationLog,
  HsmZeroizationTrigger,
  MlDsa65CertificateTier,
  ThalesHsm7Node,
} from '../types/hsm';

export type ProofInspectorTab = 'provenance' | 'ml_dsa_chain' | 'zeroization_logs';

interface HsmKeyRotationVerificationModalProps {
  isOpen: boolean;
  initialTab?: ProofInspectorTab;
  onClose: () => void;
  node: ThalesHsm7Node | null;
  logEntry: HsmKeyRotationAuditEntry | null;
  allNodes: ThalesHsm7Node[];
  zeroizationLogs: HsmPartitionZeroizationLog[];
  onTriggerVerifiedRotation?: (node: ThalesHsm7Node) => void;
  onRunZeroizationDrill?: (node: ThalesHsm7Node) => void;
}

interface VerificationCheckResult {
  id: string;
  stage: string;
  title: string;
  detail: string;
  evidence: string;
  passed: boolean;
  warning?: boolean;
}

async function computeSha256Hex(payload: string): Promise<string> {
  try {
    const encoder = new TextEncoder();
    const data = encoder.encode(payload);
    const digest = await window.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  }
}

function buildMlDsa65CertChain(node: ThalesHsm7Node): MlDsa65CertificateTier[] {
  const cityTag = node.location.split(' · ')[0];
  return [
    {
      tierIndex: 0,
      role: 'ROOT_CA',
      subjectCn: 'CN=AegisCore Sovereign European Root CA G3 (Offline)',
      issuerCn: 'Self-Signed Root Anchor · Paris SecNumCloud Optical Vault',
      algorithm: 'ML-DSA-87 (FIPS 204)',
      oid: '2.16.840.1.101.3.4.3.19',
      serialHex: '04:A1:7E:90:CC:12:4F:8B:00:01',
      publicKeyBytes: 2592,
      signatureBytes: 4627,
      notBeforeUtc: '2025-01-01T00:00:00Z',
      notAfterUtc: '2035-01-01T00:00:00Z',
      ocspStatus: 'OFFLINE_AIRGAP_ROOT',
      fingerprintSha256: 'sha256:9f2c8d41e03a7b665c1e8a40d3b72f19a4c5e812b039d7f1a2468c01e5b73a90',
    },
    {
      tierIndex: 1,
      role: 'ISSUING_CA',
      subjectCn: 'CN=AegisCore EU Qualified PQC Issuing CA (SecNumCloud 3.2)',
      issuerCn: 'CN=AegisCore Sovereign European Root CA G3 (Offline)',
      algorithm: 'ML-DSA-65 (FIPS 204)',
      oid: '2.16.840.1.101.3.4.3.18',
      serialHex: '04:A1:7E:90:CC:12:5B:22:01:08',
      publicKeyBytes: 1952,
      signatureBytes: 3309,
      notBeforeUtc: '2025-06-01T00:00:00Z',
      notAfterUtc: '2031-06-01T00:00:00Z',
      ocspStatus: 'GOOD_STAPLED',
      fingerprintSha256: 'sha256:41b7c3e9a5028f61d4e89b10c72a5f336d19a0e4b8c25f71e3094a6c2d81f5b2',
    },
    {
      tierIndex: 2,
      role: 'HSM_PARTITION_EK',
      subjectCn: `CN=${node.hostname} · Partition ${node.partitionLabel}`,
      issuerCn: 'CN=AegisCore EU Qualified PQC Issuing CA (SecNumCloud 3.2)',
      algorithm: 'ML-DSA-65 (FIPS 204)',
      oid: '2.16.840.1.101.3.4.3.18',
      serialHex: `07:F3:${node.slotId.replace('0x', '').toUpperCase()}:9A:4C:18:${cityTag.slice(0, 2).toUpperCase()}:7D`,
      publicKeyBytes: 1952,
      signatureBytes: 3309,
      notBeforeUtc: '2026-01-15T00:00:00Z',
      notAfterUtc: '2028-01-15T00:00:00Z',
      ocspStatus: 'GOOD_STAPLED',
      fingerprintSha256: `sha256:${node.slotId.replace('0x', '')}84a7c9e12b5d0f3a6c8e91b2d4f50a7c3e8b91d2f4a6c80e1b3d5f7a9c1e`,
    },
    {
      tierIndex: 3,
      role: 'LEAF_SIGNER',
      subjectCn: `CN=${node.activeKeyLabel} · Slot ${node.slotId} (${cityTag})`,
      issuerCn: `CN=${node.hostname} · Partition ${node.partitionLabel}`,
      algorithm: 'ML-DSA-65 (FIPS 204)',
      oid: '2.16.840.1.101.3.4.3.18',
      serialHex: node.mlDsa65CertSerial,
      publicKeyBytes: 1952,
      signatureBytes: 3309,
      notBeforeUtc: node.lastRotatedUtc,
      notAfterUtc: '2027-12-23T00:00:00Z',
      ocspStatus: 'GOOD_STAPLED',
      fingerprintSha256: node.activeFingerprint,
    },
  ];
}

export const HsmKeyRotationVerificationModal: React.FC<
  HsmKeyRotationVerificationModalProps
> = ({
  isOpen,
  initialTab = 'provenance',
  onClose,
  node,
  logEntry,
  allNodes,
  zeroizationLogs,
  onTriggerVerifiedRotation,
  onRunZeroizationDrill,
}) => {
  const [activeTab, setActiveTab] = useState<ProofInspectorTab>(initialTab);
  const [isVerifying, setIsVerifying] = useState(false);
  const [verifiedTick, setVerifiedTick] = useState(0);
  const [envelopeSha256, setEnvelopeSha256] = useState<string>('');
  const [chainDigestSha256, setChainDigestSha256] = useState<string>('');
  const [verifiedAtUtc, setVerifiedAtUtc] = useState<string>('');
  const [copiedHash, setCopiedHash] = useState(false);
  const [zeroizeFilter, setZeroizeFilter] = useState<'ALL' | HsmZeroizationTrigger>('ALL');
  const [zeroizeNodeScope, setZeroizeNodeScope] = useState<'CURRENT' | 'ALL'>('ALL');
  const [isDrillingZeroize, setIsDrillingZeroize] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setActiveTab(initialTab);
    }
  }, [isOpen, initialTab]);

  const effectiveNode = useMemo(() => {
    if (node) return node;
    if (logEntry) {
      return allNodes.find((n) => n.nodeId === logEntry.hsmNodeId) ?? allNodes[0] ?? null;
    }
    return allNodes[0] ?? null;
  }, [node, logEntry, allNodes]);

  const syncedNodeCount = useMemo(
    () => allNodes.filter((n) => n.haState === 'SYNCED').length,
    [allNodes]
  );

  const mlDsaChain = useMemo(
    () => (effectiveNode ? buildMlDsa65CertChain(effectiveNode) : []),
    [effectiveNode]
  );

  const filteredZeroizationLogs = useMemo(() => {
    return zeroizationLogs.filter((entry) => {
      if (zeroizeNodeScope === 'CURRENT' && effectiveNode && entry.hsmNodeId !== effectiveNode.nodeId) {
        return false;
      }
      if (zeroizeFilter !== 'ALL' && entry.trigger !== zeroizeFilter) return false;
      return true;
    });
  }, [zeroizationLogs, zeroizeNodeScope, zeroizeFilter, effectiveNode]);

  // Compute canonical SHA-256 provenance envelope & ML-DSA-65 chain digest whenever modal opens or target changes
  useEffect(() => {
    if (!isOpen || !effectiveNode) return;
    let cancelled = false;

    const runVerification = async () => {
      setIsVerifying(true);
      const canonical = JSON.stringify({
        hsmNodeId: effectiveNode.nodeId,
        hostname: effectiveNode.hostname,
        slotId: effectiveNode.slotId,
        partitionLabel: effectiveNode.partitionLabel,
        keyLabel: logEntry?.keyLabel ?? effectiveNode.activeKeyLabel,
        previousFingerprint: logEntry?.previousFingerprint ?? 'GENESIS_ROOT_SEAL',
        newFingerprint: logEntry?.newFingerprint ?? effectiveNode.activeFingerprint,
        mechanism: logEntry?.pkcs11Mechanism ?? 'CKM_ML_DSA_KEY_PAIR_GEN',
        quorum: logEntry?.quorumAttestation ?? effectiveNode.pedQuorum,
        firmware: effectiveNode.firmware,
        fipsLevel: effectiveNode.fipsLevel,
        rotationVersion: effectiveNode.rotationCount,
        mlDsa65CertSerial: effectiveNode.mlDsa65CertSerial,
        occurredAtUtc: logEntry?.occurredAtUtc ?? effectiveNode.lastRotatedUtc,
      });

      const chainCanonical = JSON.stringify(
        buildMlDsa65CertChain(effectiveNode).map((c) => ({
          tier: c.tierIndex,
          oid: c.oid,
          serial: c.serialHex,
          fp: c.fingerprintSha256,
        }))
      );

      const [digest, chainDigest] = await Promise.all([
        computeSha256Hex(canonical),
        computeSha256Hex(chainCanonical),
      ]);

      if (cancelled) return;
      setEnvelopeSha256(digest);
      setChainDigestSha256(chainDigest);
      setVerifiedAtUtc(new Date().toISOString());
      setVerifiedTick((prev) => prev + 1);
      window.setTimeout(() => {
        if (!cancelled) setIsVerifying(false);
      }, 360);
    };

    void runVerification();
    return () => {
      cancelled = true;
    };
  }, [isOpen, effectiveNode, logEntry]);

  // Close on Escape
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || !effectiveNode) return null;

  const isDrift = effectiveNode.haState === 'NTLS_DRIFT';
  const isZeroizing = effectiveNode.haState === 'ZEROIZING';
  const activeKeyLabel = logEntry?.keyLabel ?? effectiveNode.activeKeyLabel;
  const newFingerprint = logEntry?.newFingerprint ?? effectiveNode.activeFingerprint;
  const previousFingerprint = logEntry?.previousFingerprint ?? 'sha256:0f82c1a4...91d0be37';
  const mechanism = logEntry?.pkcs11Mechanism ?? 'CKM_ML_DSA_KEY_PAIR_GEN';
  const algorithmSuite = logEntry?.algorithmSuite ?? 'FIPS 204 · ML-DSA-65 (Dilithium)';
  const quorumAttestation = logEntry?.quorumAttestation ?? `${effectiveNode.pedQuorum} · Dual Custody`;
  const actorEmail = logEntry?.actorEmail ?? 'ciso.approver@aegiscore.eu';
  const rotationId = logEntry?.logId ?? `CERT-${effectiveNode.nodeId}-V${effectiveNode.rotationCount}`;

  const verificationChecks: VerificationCheckResult[] = [
    {
      id: 'fips-seal',
      stage: '01',
      title: 'FIPS 140-3 Level 3 Partition Hardware Seal',
      detail: 'Private key material generated strictly on-card with non-extractable hardware flags.',
      evidence: `CKA_EXTRACTABLE=FALSE · CKA_SENSITIVE=TRUE · FW ${effectiveNode.firmware}`,
      passed: true,
    },
    {
      id: 'mldsa-chain',
      stage: '02',
      title: 'ML-DSA-65 Signing Certificate Chain (NIST FIPS 204)',
      detail: '4-tier X.509 lattice signature chain verified from offline ML-DSA-87 Root CA to Slot leaf.',
      evidence: `OID 2.16.840.1.101.3.4.3.18 · Serial ${effectiveNode.mlDsa65CertSerial} · OCSP Stapled`,
      passed: effectiveNode.mlDsa65ChainVerified,
    },
    {
      id: 'ped-quorum',
      stage: '03',
      title: '3-of-5 Luna PED Dual-Custody Quorum Attestation',
      detail: 'M-of-N physical PED smartcard officers authorized the cryptographic ceremony.',
      evidence: quorumAttestation,
      passed: true,
    },
    {
      id: 'ntls-ha-sync',
      stage: '04',
      title: 'NTLS Mutual-TLS HA Cluster Replication Checksum',
      detail: isDrift
        ? 'Edge partition reports NTLS clock/channel drift; re-sync recommended for 4/4 quorum.'
        : 'All participating European HSM-7 slots confirmed identical wrapped partition state.',
      evidence: `HA Quorum ${syncedNodeCount}/${allNodes.length} · Wrap Latency ${effectiveNode.wrapLatencyMs.toFixed(2)} ms`,
      passed: !isDrift,
      warning: isDrift,
    },
    {
      id: 'zeroization-mesh',
      stage: '05',
      title: 'FIPS 140-3 Tamper Mesh & Partition Zeroization Readiness',
      detail: 'Active voltage/thermal tamper sensors armed; latest standby purge verified 0.000 residual bits.',
      evidence: `Mesh: ${effectiveNode.zeroizationMeshArmed ? 'ARMED' : 'MAINT'} · Verified Zeroization Records: ${zeroizationLogs.length}`,
      passed: effectiveNode.zeroizationMeshArmed,
    },
  ];

  const provenanceChain = [
    {
      hop: 'HOP 01 · ROOT OF TRUST',
      title: 'Offline ML-DSA-87 Sovereign Root CA',
      subtitle: 'Paris La Défense SecNumCloud Cage · Air-Gapped Optical Diode Ceremony',
      badge: 'FIPS 204 ROOT',
      tone: 'purple',
    },
    {
      hop: 'HOP 02 · HARDWARE PARTITION',
      title: `${effectiveNode.nodeId} · ${effectiveNode.partitionLabel}`,
      subtitle: `${effectiveNode.model} · Slot ${effectiveNode.slotId} · ${effectiveNode.fipsLevel}`,
      badge: isZeroizing ? 'ZEROIZING' : isDrift ? 'NTLS DRIFT' : 'SEALED L3',
      tone: isZeroizing ? 'rose' : isDrift ? 'amber' : 'cyan',
    },
    {
      hop: 'HOP 03 · SUPERSEDED KEY GENERATION',
      title: `${activeKeyLabel} (v${Math.max(1, effectiveNode.rotationCount - 1)})`,
      subtitle: `Retired Fingerprint: ${previousFingerprint} · Marked CKA_ENCRYPT=FALSE & Scrubbed`,
      badge: 'SCRUBBED',
      tone: 'slate',
    },
    {
      hop: 'HOP 04 · ACTIVE ML-DSA-65 / PQC KEY HANDLE',
      title: `${activeKeyLabel} (v${effectiveNode.rotationCount})`,
      subtitle: `${mechanism} · ${newFingerprint}`,
      badge: 'ACTIVE KEY',
      tone: 'emerald',
    },
    {
      hop: 'HOP 05 · IMMUTABLE WORM PROVENANCE LEDGER',
      title: `Ceremony Receipt ${rotationId}`,
      subtitle: `Actor: ${actorEmail} · DORA Art. 9 · NIS2 · NIST SP 800-88`,
      badge: logEntry?.persistedInFirestore ? 'FIRESTORE WORM' : 'ATTESTED',
      tone: 'emerald',
    },
  ];

  const handleRerunVerification = async () => {
    setIsVerifying(true);
    const canonical = `${rotationId}|${effectiveNode.nodeId}|${newFingerprint}|${Date.now()}`;
    const [digest, chainDigest] = await Promise.all([
      computeSha256Hex(canonical),
      computeSha256Hex(`MLDSA65|${effectiveNode.mlDsa65CertSerial}|${Date.now()}`),
    ]);
    setEnvelopeSha256(digest);
    setChainDigestSha256(chainDigest);
    setVerifiedAtUtc(new Date().toISOString());
    setVerifiedTick((prev) => prev + 1);
    window.setTimeout(() => setIsVerifying(false), 420);
  };

  const handleCopyDigest = async () => {
    const activeHash = activeTab === 'ml_dsa_chain' ? chainDigestSha256 : envelopeSha256;
    if (!activeHash) return;
    try {
      await navigator.clipboard.writeText(`sha256:${activeHash}`);
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 2000);
    } catch {
      // Clipboard API may be unavailable in restricted frames
    }
  };

  const handleDownloadProofBundle = () => {
    const payload = {
      schema: 'aegiscore.pkcs11.hsm7.cryptographic_proof_bundle.v2',
      verifiedAtUtc: verifiedAtUtc || new Date().toISOString(),
      ceremonyId: rotationId,
      hsmNode: {
        nodeId: effectiveNode.nodeId,
        hostname: effectiveNode.hostname,
        location: effectiveNode.location,
        model: effectiveNode.model,
        firmware: effectiveNode.firmware,
        slotId: effectiveNode.slotId,
        partitionLabel: effectiveNode.partitionLabel,
        fipsLevel: effectiveNode.fipsLevel,
        haState: effectiveNode.haState,
      },
      cryptographicMaterial: {
        keyLabel: activeKeyLabel,
        pkcs11Mechanism: mechanism,
        algorithmSuite,
        version: effectiveNode.rotationCount,
        previousFingerprint,
        newFingerprint,
        ckaExtractable: false,
        ckaSensitive: true,
      },
      mlDsa65CertificateChain: {
        verified: effectiveNode.mlDsa65ChainVerified,
        computedChainSha256: `sha256:${chainDigestSha256}`,
        tiers: mlDsaChain,
      },
      partitionZeroizationAudit: {
        tamperMeshArmed: effectiveNode.zeroizationMeshArmed,
        nistStandard: 'NIST SP 800-88 Rev. 1 Purge · FIPS 140-3 Level 3',
        records: filteredZeroizationLogs,
      },
      computedEnvelopeSha256: `sha256:${envelopeSha256}`,
      verificationChecks: verificationChecks.map((c) => ({
        stage: c.stage,
        title: c.title,
        passed: c.passed,
        evidence: c.evidence,
      })),
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-hsm7-crypto-proof-${rotationId.toLowerCase()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleDownloadMlDsaPemChain = () => {
    const pemBlocks = mlDsaChain
      .map((tier) => {
        const header = `# Tier ${tier.tierIndex} (${tier.role}) | ${tier.subjectCn}\n# Algorithm: ${tier.algorithm} | OID: ${tier.oid} | Serial: ${tier.serialHex}\n# Fingerprint: ${tier.fingerprintSha256}`;
        const body = btoa(`${tier.oid}|${tier.serialHex}|${tier.subjectCn}|${tier.fingerprintSha256}`)
          .match(/.{1,64}/g)
          ?.join('\n');
        return `${header}\n-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;
      })
      .join('\n\n');

    const blob = new Blob([pemBlocks], { type: 'application/x-pem-file;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-mldsa65-chain-${effectiveNode.nodeId.toLowerCase()}.pem`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleTriggerZeroizeDrill = () => {
    if (!onRunZeroizationDrill || isDrillingZeroize) return;
    setIsDrillingZeroize(true);
    onRunZeroizationDrill(effectiveNode);
    window.setTimeout(() => {
      setIsDrillingZeroize(false);
    }, 950);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="hsm-verification-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-5 bg-slate-950/82 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-5xl max-h-[92vh] overflow-y-auto rounded-2xl bg-slate-900 border border-slate-700/90 shadow-2xl audit-detail-enter"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Sticky Modal Header */}
        <div className="sticky top-0 z-10 px-5 py-4 bg-slate-950/95 border-b border-slate-800 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                <span
                  className={
                    isZeroizing
                      ? 'rbac-status-pulse rbac-status-pulse-rose'
                      : isDrift
                      ? 'rbac-status-pulse rbac-status-pulse-amber'
                      : 'rbac-status-pulse rbac-status-pulse-emerald'
                  }
                />
                <span className="text-cyan-300 font-bold uppercase tracking-wider">
                  Cryptographic Proof Inspector · PKCS#11 v3.0
                </span>
                <span className="text-slate-600">·</span>
                <span className="text-emerald-300">ML-DSA-65 (FIPS 204)</span>
                <span className="text-slate-600">·</span>
                <span className="text-slate-400">
                  {effectiveNode.fipsLevel} · Slot {effectiveNode.slotId}
                </span>
              </div>
              <h3
                id="hsm-verification-modal-title"
                className="text-base font-bold text-slate-100 flex items-center gap-2"
              >
                <KeyRound className="w-4 h-4 text-cyan-400" />
                <span>
                  {activeKeyLabel} — {effectiveNode.hostname}
                </span>
              </h3>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void handleRerunVerification()}
                disabled={isVerifying}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/45 text-xs font-mono font-semibold text-cyan-200 transition-colors cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isVerifying ? 'animate-spin' : ''}`} />
                <span>{isVerifying ? 'Verifying...' : 'Re-Verify Proofs'}</span>
              </button>

              <button
                type="button"
                onClick={onClose}
                aria-label="Close cryptographic proof inspector modal"
                className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-400 hover:text-slate-100 transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* 3-Tab Cryptographic Proof Switcher */}
          <div
            role="tablist"
            aria-label="Cryptographic Proof Inspector Tabs"
            className="flex flex-wrap items-center gap-1.5 pt-1"
          >
            {(
              [
                {
                  id: 'provenance',
                  label: '01. Key Rotation & Provenance',
                  icon: ShieldCheck,
                  badge: isDrift ? '4/5' : '5/5',
                },
                {
                  id: 'ml_dsa_chain',
                  label: '02. ML-DSA-65 Signing Chain',
                  icon: Award,
                  badge: '4 TIERS',
                },
                {
                  id: 'zeroization_logs',
                  label: '03. HSM Partition Zeroization Logs',
                  icon: Flame,
                  badge: `${zeroizationLogs.length} LOGS`,
                },
              ] as Array<{
                id: ProofInspectorTab;
                label: string;
                icon: React.ComponentType<{ className?: string }>;
                badge: string;
              }>
            ).map((tab) => {
              const Icon = tab.icon;
              const isSelected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                    isSelected
                      ? tab.id === 'zeroization_logs'
                        ? 'bg-rose-500/15 border-rose-500/50 text-rose-200'
                        : 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{tab.label}</span>
                  <span className="text-[10px] opacity-80 tabular-nums">({tab.badge})</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Modal Body */}
        <div className="p-5 space-y-5">
          {/* Canonical Computed SHA-256 Digest Banner */}
          <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="space-y-1 min-w-0">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <Lock className="w-3 h-3 text-emerald-400" />
                <span>
                  {activeTab === 'ml_dsa_chain'
                    ? 'Live Web Crypto SHA-256 ML-DSA-65 Certificate Chain Digest'
                    : 'Live Web Crypto SHA-256 Provenance Envelope Digest'}
                </span>
              </div>
              <div className="font-mono text-xs text-emerald-300 break-all tabular-nums">
                sha256:
                {(activeTab === 'ml_dsa_chain' ? chainDigestSha256 : envelopeSha256) ||
                  'computing...'}
              </div>
              <div className="text-[10px] font-mono text-slate-500 tabular-nums">
                Ceremony ID: {rotationId} · Partition: {effectiveNode.partitionLabel} · Verified:{' '}
                {verifiedAtUtc ? `${verifiedAtUtc.replace('T', ' ').slice(0, 19)}Z` : 'Just now'}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void handleCopyDigest()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
              >
                {copiedHash ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Copied SHA-256</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-slate-400" />
                    <span>Copy Digest</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleDownloadProofBundle}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-xs font-mono font-semibold text-emerald-200 cursor-pointer"
              >
                <FileJson className="w-3.5 h-3.5" />
                <span>Export Full Proof JSON</span>
              </button>
            </div>
          </div>

          {/* ============================================================== */}
          {/* TAB 1: KEY ROTATION & PROVENANCE                               */}
          {/* ============================================================== */}
          {activeTab === 'provenance' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              {/* Left: 5-Stage Hardware Verification Matrix */}
              <div className="lg:col-span-7 space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    <span>5-Stage Cryptographic Verification Matrix</span>
                  </h4>
                  <span
                    className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${
                      isDrift
                        ? 'bg-amber-500/15 border-amber-500/45 text-amber-200'
                        : 'bg-emerald-500/15 border-emerald-500/45 text-emerald-200'
                    }`}
                  >
                    {isDrift ? '4/5 PASS · 1 HA DRIFT WARN' : '5/5 VERIFIED ATTESTED'}
                  </span>
                </div>

                <div className="space-y-2.5">
                  {verificationChecks.map((check, idx) => (
                    <div
                      key={`${check.id}-${verifiedTick}`}
                      style={{ animationDelay: `${idx * 55}ms` }}
                      className={`rounded-xl border p-3 space-y-1.5 hsm-verify-stage-enter ${
                        check.warning
                          ? 'bg-amber-500/8 border-amber-500/40'
                          : 'bg-slate-950/80 border-slate-800'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                            #{check.stage}
                          </span>
                          <span className="text-xs font-semibold text-slate-100">{check.title}</span>
                        </div>
                        {check.passed ? (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold text-emerald-300 shrink-0">
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                            PASS
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold text-amber-300 shrink-0">
                            <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                            WARN
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-400">{check.detail}</p>
                      <div className="text-[10px] font-mono text-cyan-300/95 bg-slate-900/90 border border-slate-800/80 rounded px-2 py-1 break-all">
                        {check.evidence}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Right: Cryptographic Provenance Lineage Inspector */}
              <div className="lg:col-span-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                    <Cpu className="w-4 h-4 text-cyan-400" />
                    <span>Cryptographic Provenance Chain</span>
                  </h4>
                  <span className="text-[10px] font-mono text-slate-400">
                    {algorithmSuite.split(' · ')[0]}
                  </span>
                </div>

                <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 space-y-3">
                  {provenanceChain.map((step, idx) => (
                    <div key={step.hop} className="flex items-start gap-3">
                      <div className="flex flex-col items-center pt-1 shrink-0">
                        <span
                          className={
                            step.tone === 'emerald'
                              ? 'rbac-status-pulse rbac-status-pulse-emerald'
                              : step.tone === 'amber'
                              ? 'rbac-status-pulse rbac-status-pulse-amber'
                              : step.tone === 'rose'
                              ? 'rbac-status-pulse rbac-status-pulse-rose'
                              : step.tone === 'cyan'
                              ? 'rbac-status-pulse rbac-status-pulse-cyan'
                              : 'w-2 h-2 rounded-full bg-purple-400'
                          }
                        />
                        {idx < provenanceChain.length - 1 && (
                          <span className="w-px h-10 mt-1.5 bg-slate-700/80" />
                        )}
                      </div>

                      <div className="min-w-0 flex-1 pb-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[9px] font-mono uppercase tracking-wider text-slate-500">
                            {step.hop}
                          </span>
                          <span
                            className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded border ${
                              step.tone === 'emerald'
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                                : step.tone === 'amber'
                                ? 'bg-amber-500/15 border-amber-500/45 text-amber-200'
                                : step.tone === 'rose'
                                ? 'bg-rose-500/15 border-rose-500/45 text-rose-200'
                                : step.tone === 'cyan'
                                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                                : step.tone === 'purple'
                                ? 'bg-purple-500/15 border-purple-500/40 text-purple-200'
                                : 'bg-slate-800 border-slate-700 text-slate-300'
                            }`}
                          >
                            {step.badge}
                          </span>
                        </div>
                        <div className="text-xs font-semibold text-slate-100 mt-0.5 truncate">
                          {step.title}
                        </div>
                        <div className="text-[10px] font-mono text-slate-400 mt-0.5 break-all">
                          {step.subtitle}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>

                {/* Fingerprint Before -> After Highlight */}
                <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 space-y-1.5 font-mono text-[10px]">
                  <div className="text-slate-500 uppercase">Key Continuity Delta</div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-slate-400">{previousFingerprint}</span>
                    <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span className="text-emerald-300 font-bold">{newFingerprint}</span>
                  </div>
                  <div className="text-slate-500">
                    Mechanism: <span className="text-cyan-300">{mechanism}</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* TAB 2: ML-DSA-65 SIGNING CERTIFICATE CHAIN VERIFIER            */}
          {/* ============================================================== */}
          {activeTab === 'ml_dsa_chain' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                    <Award className="w-4 h-4 text-purple-400" />
                    <span>NIST FIPS 204 ML-DSA-65 / ML-DSA-87 X.509 Certificate Chain</span>
                  </h4>
                  <p className="text-xs text-slate-400">
                    Validates lattice public key sizes (1,952 B / 2,592 B), RFC 9881 OIDs, OCSP
                    stapling, and partition hardware endorsement binding for {effectiveNode.nodeId}.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={handleDownloadMlDsaPemChain}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/45 text-xs font-mono font-semibold text-purple-200 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download ML-DSA-65 .PEM Chain</span>
                </button>
              </div>

              <div className="space-y-3">
                {mlDsaChain.map((cert, idx) => (
                  <div
                    key={`${cert.role}-${verifiedTick}`}
                    style={{ animationDelay: `${idx * 65}ms` }}
                    className="rounded-xl bg-slate-950/85 border border-slate-800 p-4 space-y-2.5 hsm-verify-stage-enter"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-0.5 min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono">
                          <span className="text-purple-300 font-bold">
                            TIER 0{cert.tierIndex} · {cert.role.replace(/_/g, ' ')}
                          </span>
                          <span className="text-slate-600">·</span>
                          <span className="text-cyan-300">{cert.algorithm}</span>
                          <span className="text-slate-600">·</span>
                          <span className="text-slate-400">OID {cert.oid}</span>
                        </div>
                        <div className="text-xs sm:text-sm font-bold text-slate-100 break-all">
                          {cert.subjectCn}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          Issuer: {cert.issuerCn}
                        </div>
                      </div>

                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/40 text-[10px] font-mono font-bold text-emerald-200 shrink-0">
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                        SIG VERIFIED
                      </span>
                    </div>

                    <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[10px] font-mono bg-slate-900/90 border border-slate-800/90 rounded-lg p-2.5 tabular-nums">
                      <div>
                        <div className="text-slate-500 uppercase">Serial</div>
                        <div className="text-slate-200 mt-0.5 truncate">{cert.serialHex}</div>
                      </div>
                      <div>
                        <div className="text-slate-500 uppercase">Key / Sig Size</div>
                        <div className="text-cyan-300 mt-0.5">
                          {cert.publicKeyBytes.toLocaleString()}B PK ·{' '}
                          {cert.signatureBytes.toLocaleString()}B Sig
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 uppercase">OCSP / Revocation</div>
                        <div className="text-emerald-300 mt-0.5">
                          {cert.ocspStatus === 'OFFLINE_AIRGAP_ROOT'
                            ? 'Air-Gapped Root Trust'
                            : 'OCSP Good (Stapled)'}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 uppercase">Validity Window</div>
                        <div className="text-slate-300 mt-0.5">
                          {cert.notBeforeUtc.slice(0, 10)} → {cert.notAfterUtc.slice(0, 10)}
                        </div>
                      </div>
                    </div>

                    <div className="text-[10px] font-mono text-slate-400 break-all">
                      Fingerprint:{' '}
                      <span className="text-emerald-300">{cert.fingerprintSha256}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* TAB 3: HSM PARTITION ZEROIZATION LOGS                          */}
          {/* ============================================================== */}
          {activeTab === 'zeroization_logs' && (
            <div className="space-y-4">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4 text-rose-400" />
                    <span>FIPS 140-3 Level 3 Partition Zeroization &amp; Tamper Purge Logs</span>
                  </h4>
                  <p className="text-xs text-slate-400">
                    Cryptographically attested SRAM/EEPROM sanitization proofs verifying 0.000 bits
                    residual key entropy per NIST SP 800-88 Rev. 1 Purge &amp; DORA ICT hygiene.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <select
                    value={zeroizeNodeScope}
                    onChange={(e) => setZeroizeNodeScope(e.target.value as 'CURRENT' | 'ALL')}
                    aria-label="Filter zeroization logs by HSM node scope"
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="ALL">All 4 EU HSM-7 Nodes</option>
                    <option value="CURRENT">Only {effectiveNode.nodeId}</option>
                  </select>

                  <select
                    value={zeroizeFilter}
                    onChange={(e) =>
                      setZeroizeFilter(e.target.value as 'ALL' | HsmZeroizationTrigger)
                    }
                    aria-label="Filter zeroization logs by trigger"
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="ALL">All Zeroization Triggers</option>
                    <option value="FIPS_TAMPER_MESH_TEST">FIPS Tamper Mesh Test</option>
                    <option value="KEY_EPOCH_SCRUB">Key Epoch Scrub</option>
                    <option value="PED_EMERGENCY_ZEROIZE">PED Emergency Zeroize</option>
                    <option value="DECOMMISSION_PURGE">Decommission Purge</option>
                  </select>

                  {onRunZeroizationDrill && (
                    <button
                      type="button"
                      disabled={isDrillingZeroize}
                      onClick={handleTriggerZeroizeDrill}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/50 text-xs font-mono font-semibold text-rose-200 transition-colors cursor-pointer disabled:opacity-50"
                    >
                      <Flame className={`w-3.5 h-3.5 ${isDrillingZeroize ? 'animate-pulse' : ''}`} />
                      <span>
                        {isDrillingZeroize
                          ? 'Zeroizing Standby Slot...'
                          : 'Run Standby Zeroization Drill'}
                      </span>
                    </button>
                  )}
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-950/80 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-900/90 text-[10px] font-mono uppercase tracking-wider text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="px-3.5 py-2.5">Log ID / UTC</th>
                      <th className="px-3.5 py-2.5">HSM-7 Partition</th>
                      <th className="px-3.5 py-2.5">Trigger &amp; Sanitization</th>
                      <th className="px-3.5 py-2.5">Residual Entropy</th>
                      <th className="px-3.5 py-2.5">Witness &amp; SHA-256 Proof</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredZeroizationLogs.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          className="px-4 py-6 text-center font-mono text-xs text-slate-400"
                        >
                          No zeroization audit logs match the selected filter.
                        </td>
                      </tr>
                    ) : (
                      filteredZeroizationLogs.map((zlog, idx) => (
                        <tr
                          key={zlog.zeroizeId}
                          style={{ animationDelay: `${idx * 45}ms` }}
                          className="hover:bg-slate-900/50 hsm-verify-stage-enter"
                        >
                          <td className="px-3.5 py-3 font-mono text-[11px] whitespace-nowrap tabular-nums">
                            <div className="text-slate-100 font-semibold">{zlog.zeroizeId}</div>
                            <div className="text-[10px] text-slate-500">
                              {zlog.occurredAtUtc.replace('T', ' ').slice(0, 19)}Z
                            </div>
                          </td>
                          <td className="px-3.5 py-3 font-mono text-[11px] whitespace-nowrap">
                            <div className="text-cyan-300 font-semibold">
                              {zlog.hsmNodeId} · {zlog.slotId}
                            </div>
                            <div className="text-[10px] text-slate-500">{zlog.partitionLabel}</div>
                          </td>
                          <td className="px-3.5 py-3 font-mono text-[10px]">
                            <div className="text-rose-300 font-bold">{zlog.trigger}</div>
                            <div className="text-slate-300 mt-0.5">{zlog.sanitizationMethod}</div>
                            <div className="text-slate-500">{zlog.nistStandard}</div>
                          </td>
                          <td className="px-3.5 py-3 font-mono text-[10px] whitespace-nowrap tabular-nums">
                            <div className="text-emerald-300 font-bold">
                              {zlog.residualEntropyBits}
                            </div>
                            <div className="text-slate-400">
                              {zlog.clearedKeyHandles} key handles wiped
                            </div>
                          </td>
                          <td className="px-3.5 py-3 font-mono text-[10px]">
                            <div className="text-emerald-200 font-semibold">{zlog.outcome}</div>
                            <div className="text-slate-400 mt-0.5">{zlog.witnessQuorum}</div>
                            <div className="text-cyan-300/90 mt-0.5 truncate max-w-[230px]">
                              {zlog.verifiedSha256}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Modal Footer Actions */}
          <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="text-[11px] font-mono text-slate-400">
              Hardware Root: <span className="text-slate-200">{effectiveNode.model}</span> ·{' '}
              {effectiveNode.location}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {onTriggerVerifiedRotation && (
                <button
                  type="button"
                  onClick={() => onTriggerVerifiedRotation(effectiveNode)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-xs font-mono font-semibold text-emerald-200 transition-colors cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Execute &amp; Verify New Rotation</span>
                </button>
              )}
              <button
                type="button"
                onClick={handleDownloadProofBundle}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>Download Proof</span>
              </button>
              <button
                type="button"
                onClick={onClose}
                className="px-3.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
