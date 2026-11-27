import React, { useEffect, useMemo, useState } from 'react';
import {
  Link2,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Plus,
  Download,
  FileJson,
  RefreshCw,
  Lock,
  Loader2,
  Scale,
  Fingerprint,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  EdrSensor,
  FirewallNode,
  IncidentAnalysisResult,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import { useFirebase } from '../context/FirebaseContext';

interface ForensicChainOfCustodyDashboardProps {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

type CustodyPhase =
  | 'INITIAL_DETECTION'
  | 'TRIAGE_ATTRIBUTION'
  | 'KERNEL_CONTAINMENT'
  | 'FORENSIC_PRESERVATION'
  | 'ERADICATION_RECOVERY'
  | 'FINAL_RESOLUTION';

interface RawCustodyStage {
  stageIndex: number;
  phase: CustodyPhase;
  timestampUtc: string;
  custodian: string;
  systemRef: string;
  actionSummary: string;
  artifactRef: string;
}

interface HashedCustodyBlock extends RawCustodyStage {
  prevHash: string;
  blockHash: string;
  tampered?: boolean;
  recomputedHash?: string;
  linkValid: boolean;
}

interface IncidentCaseRecord {
  incidentId: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  status: 'ACTIVE' | 'CONTAINED' | 'RESOLVED';
  jurisdiction: string;
  stages: RawCustodyStage[];
}

interface ChainSealReceipt {
  sealId: string;
  signedAtUtc: string;
  chainValid: boolean;
  chainRootSha256: string;
  chainRootSha3: string;
  ed25519SignatureBase64: string;
  signerKeyId: string;
  rfc3161Imprint: string;
}

const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

const PHASE_LABELS: Record<CustodyPhase, string> = {
  INITIAL_DETECTION: '01 · Initial Detection',
  TRIAGE_ATTRIBUTION: '02 · Triage & AI Attribution',
  KERNEL_CONTAINMENT: '03 · Containment & Isolation',
  FORENSIC_PRESERVATION: '04 · Forensic Preservation',
  ERADICATION_RECOVERY: '05 · Eradication & Recovery',
  FINAL_RESOLUTION: '06 · Final Resolution & Closure',
};

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function computeHashChain(
  incidentId: string,
  stages: RawCustodyStage[],
  tamperedIndex: number | null
): Promise<HashedCustodyBlock[]> {
  const result: HashedCustodyBlock[] = [];
  let prevHash = GENESIS_HASH;
  let intactPrevHash = GENESIS_HASH;

  for (let i = 0; i < stages.length; i += 1) {
    const st = stages[i];
    const canonicalIntact = JSON.stringify({
      incidentId,
      stageIndex: st.stageIndex,
      phase: st.phase,
      timestampUtc: st.timestampUtc,
      custodian: st.custodian,
      systemRef: st.systemRef,
      actionSummary: st.actionSummary,
      artifactRef: st.artifactRef,
      prevHash: intactPrevHash,
    });
    const originalBlockHash = await sha256Hex(canonicalIntact);

    const effectiveSummary =
      tamperedIndex === i ? `${st.actionSummary} [UNAUTHORIZED POST-HOC ALTERATION]` : st.actionSummary;

    const canonicalObserved = JSON.stringify({
      incidentId,
      stageIndex: st.stageIndex,
      phase: st.phase,
      timestampUtc: st.timestampUtc,
      custodian: st.custodian,
      systemRef: st.systemRef,
      actionSummary: effectiveSummary,
      artifactRef: st.artifactRef,
      prevHash,
    });
    const recomputedHash = await sha256Hex(canonicalObserved);
    const linkValid = prevHash === intactPrevHash && recomputedHash === originalBlockHash;

    result.push({
      ...st,
      actionSummary: effectiveSummary,
      prevHash: intactPrevHash,
      blockHash: originalBlockHash,
      recomputedHash,
      tampered: tamperedIndex === i,
      linkValid,
    });

    intactPrevHash = originalBlockHash;
    prevHash = recomputedHash;
  }
  return result;
}

export const ForensicChainOfCustodyDashboard: React.FC<ForensicChainOfCustodyDashboardProps> = ({
  latestAnalysis,
  telemetryEvents,
  playbooks,
  firewalls,
  edrSensors,
}) => {
  const { user } = useFirebase();

  const initialCases = useMemo<IncidentCaseRecord[]>(() => {
    const liveIncId = latestAnalysis?.incidentId || 'INC-2026-8910';
    const topEvent = telemetryEvents[0];
    const primaryFw = firewalls[0]?.name || 'obsd-gw-edge-alpha';
    const primaryEdr = edrSensors[0]?.hostname || 'edr-lin-k8s01';
    const primaryPb = playbooks[0]?.playbookId || 'PB-SOAR-01';

    return [
      {
        incidentId: liveIncId,
        title:
          latestAnalysis?.threatClassification ||
          'Multi-Vector C2 Beaconing & Lateral Memory Injection',
        severity: latestAnalysis?.severity === 'HIGH' ? 'HIGH' : 'CRITICAL',
        status: 'CONTAINED',
        jurisdiction: 'EU eIDAS Art. 41 · ISO/IEC 27037 · DORA Art. 19',
        stages: [
          {
            stageIndex: 1,
            phase: 'INITIAL_DETECTION',
            timestampUtc: '2026-11-27T09:12:04.142Z',
            custodian: 'Automated eBPF/PF Telemetry Collector',
            systemRef: topEvent?.device || primaryFw,
            actionSummary:
              topEvent?.message ||
              'pflog0: High-rate SYN flood & jittered HTTPS C2 beaconing detected from 198.51.100.187 (Z-score +4.82σ).',
            artifactRef: 'pcap://obsd-gw-edge-alpha/pflog0_20261127_0912.pcapng',
          },
          {
            stageIndex: 2,
            phase: 'TRIAGE_ATTRIBUTION',
            timestampUtc: '2026-11-27T09:12:19.885Z',
            custodian: 'Dr. Claire Moreau (L2 DFIR Lead)',
            systemRef: 'AegisCore Predictive AI Engine',
            actionSummary:
              'Correlated MITRE ATT&CK T1071.001 (Web C2), T1059.004 (memfd_create), and T1190; confirmed active Phase-5 progression toward core FreeBSD database cluster.',
            artifactRef: `analysis://${liveIncId}/mitre_attribution_v1.json`,
          },
          {
            stageIndex: 3,
            phase: 'KERNEL_CONTAINMENT',
            timestampUtc: '2026-11-27T09:12:27.410Z',
            custodian: `SOAR Autonomous Enforcer (${primaryPb})`,
            systemRef: `${primaryFw} + ${primaryEdr}`,
            actionSummary:
              'Synchronized drop injected into OpenBSD PF <bruteforce>, FreeBSD IPFW table(1), Linux eBPF xdp_drop_map; compromised worker host isolated to VLAN 999.',
            artifactRef: `soar://${primaryPb}/kernel_enforcement_rc0.log`,
          },
          {
            stageIndex: 4,
            phase: 'FORENSIC_PRESERVATION',
            timestampUtc: '2026-11-27T09:15:42.019Z',
            custodian: 'Dr. Claire Moreau (Forensic Custodian)',
            systemRef: primaryEdr,
            actionSummary:
              'Volatile RAM snapshot (pid:49102) captured to WORM forensic storage and sealed with SHA-256 & RFC 3161 TSA timestamp.',
            artifactRef: '/var/log/aegis_forensics/snap_49102_20261127.raw',
          },
          {
            stageIndex: 5,
            phase: 'ERADICATION_RECOVERY',
            timestampUtc: '2026-11-27T09:38:11.604Z',
            custodian: 'Marc Delacroix (Sovereign SRE Lead)',
            systemRef: 'Scaleway EU PostgreSQL RDB (fr-par)',
            actionSummary:
              'Terminated fileless payload, rotated ML-KEM-768 / Ed25519 enclave session keys, and verified PostgreSQL WAL PITR integrity with zero data corruption.',
            artifactRef: 'pitr://scaleway-fr-par/wal_checkpoint_0x9F4A.verify',
          },
        ],
      },
      {
        incidentId: 'INC-2026-7402',
        title: 'Blood Bank Cold-Chain LIMS Ransomware & Modbus Tamper Attempt',
        severity: 'CRITICAL',
        status: 'RESOLVED',
        jurisdiction: 'French CPC Art. 202 · NIS2 Healthcare · ANSSI DFIR',
        stages: [
          {
            stageIndex: 1,
            phase: 'INITIAL_DETECTION',
            timestampUtc: '2026-11-24T03:41:10.008Z',
            custodian: 'OT/ICS Optical Diode Sensor',
            systemRef: 'cryo-diode-paris-02',
            actionSummary:
              'Blocked unauthorized Modbus FC-06 setpoint write targeting -80°C plasma storage array originating from compromised hospital billing subnet.',
            artifactRef: 'modbus://cryo-diode-paris-02/drop_fc06_0341.pcap',
          },
          {
            stageIndex: 2,
            phase: 'KERNEL_CONTAINMENT',
            timestampUtc: '2026-11-24T03:41:16.920Z',
            custodian: 'Autonomous Perimeter SOAR',
            systemRef: 'lin-ebpf-nft-node01',
            actionSummary:
              'Severed hospital IT-to-LIMS east-west bridge and locked cryo-PLC optical diode to strict telemetry read-only mode in 6.9 seconds.',
            artifactRef: 'soar://PB-HEALTH-04/isolation_confirm.log',
          },
          {
            stageIndex: 3,
            phase: 'FORENSIC_PRESERVATION',
            timestampUtc: '2026-11-24T04:05:33.511Z',
            custodian: 'CISO & Hospital DPO Custodian',
            systemRef: 'Scaleway PostgreSQL LIMS Vault',
            actionSummary:
              'Preserved full PostgreSQL WAL segment and ABO/Rh blood-typing audit log; confirmed zero patient cross-match tables altered prior to isolation.',
            artifactRef: 'wal://lims-eu-fr-par/segment_00000001000000A4.tar.zst',
          },
          {
            stageIndex: 4,
            phase: 'FINAL_RESOLUTION',
            timestampUtc: '2026-11-24T06:22:00.000Z',
            custodian: 'Judicial Commissaire de Justice & CISO',
            systemRef: 'AegisCore Legal Closure Vault',
            actionSummary:
              'Filed ANSSI / CNIL Art. 33 regulatory dossier with verified SHA-256 chain of custody; cold-chain resumed full clinical operations with zero plasma loss.',
            artifactRef: 'dossier://ANSSI-2026-7402/signed_closure.pdf',
          },
        ],
      },
      {
        incidentId: 'INC-2026-6815',
        title: 'Transatlantic Subsea CLS (GCF/NAP Miami) BGP Route Hijack Probe',
        severity: 'HIGH',
        status: 'RESOLVED',
        jurisdiction: 'EU DORA Art. 19 · ISO/IEC 27037 · ITU-T Telecom',
        stages: [
          {
            stageIndex: 1,
            phase: 'INITIAL_DETECTION',
            timestampUtc: '2026-11-19T14:08:51.201Z',
            custodian: 'RPKI / BGP Route Collector',
            systemRef: 'mia-nap-mi1-xdp01',
            actionSummary:
              'Detected invalid AS-PATH prefix announcement targeting Guadeloupe-to-Miami Global Caribbean Fiber transit subnet.',
            artifactRef: 'bgp://mia-nap-mi1/rpki_invalid_1408.mrt',
          },
          {
            stageIndex: 2,
            phase: 'KERNEL_CONTAINMENT',
            timestampUtc: '2026-11-19T14:08:54.812Z',
            custodian: 'Autonomous XDP Border Enforcer',
            systemRef: 'obsd-gw-edge-alpha',
            actionSummary:
              'Dropped RPKI-invalid announcements and shifted clearing telemetry cleanly to Southern Caribbean Fiber ML-KEM-768 backup tunnel.',
            artifactRef: 'bgp://obsd-gw-edge-alpha/failover_scf_rc0.log',
          },
          {
            stageIndex: 3,
            phase: 'FINAL_RESOLUTION',
            timestampUtc: '2026-11-19T15:10:00.000Z',
            custodian: 'Network Security Director',
            systemRef: 'AegisCore Legal Closure Vault',
            actionSummary:
              'Upstream transit peer filtered rogue ASN; zero packet leakage verified via SHA-256 flow digests; court-ready incident chain sealed.',
            artifactRef: 'dossier://DORA-CLS-6815/final_closure.pdf',
          },
        ],
      },
    ];
  }, [latestAnalysis, telemetryEvents, playbooks, firewalls, edrSensors]);

  const [cases, setCases] = useState<IncidentCaseRecord[]>(initialCases);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(initialCases[0].incidentId);
  const [tamperedStageIndex, setTamperedStageIndex] = useState<number | null>(null);
  const [hashedChain, setHashedChain] = useState<HashedCustodyBlock[]>([]);

  // Append Stage Form
  const [newPhase, setNewPhase] = useState<CustodyPhase>('FINAL_RESOLUTION');
  const [newCustodian, setNewCustodian] = useState(
    user?.displayName || 'CISO / Lead Forensic Custodian'
  );
  const [newSystemRef, setNewSystemRef] = useState('AegisCore Legal Closure Vault');
  const [newActionSummary, setNewActionSummary] = useState('');
  const [newArtifactRef, setNewArtifactRef] = useState('');

  // Signing & Export State
  const [isExporting, setIsExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [lastReceipt, setLastReceipt] = useState<ChainSealReceipt | null>(null);

  const activeCase = useMemo(
    () => cases.find((c) => c.incidentId === selectedIncidentId) || cases[0],
    [cases, selectedIncidentId]
  );

  // Recompute real WebCrypto SHA-256 hash chain whenever active case or tamper simulation changes
  useEffect(() => {
    let cancelled = false;
    void computeHashChain(activeCase.incidentId, activeCase.stages, tamperedStageIndex).then(
      (computed) => {
        if (!cancelled) setHashedChain(computed);
      }
    );
    return () => {
      cancelled = true;
    };
  }, [activeCase, tamperedStageIndex]);

  const isChainIntact = hashedChain.length > 0 && hashedChain.every((b) => b.linkValid);
  const terminalHash = hashedChain[hashedChain.length - 1]?.blockHash || GENESIS_HASH;

  const handleAppendStage = async (e: React.FormEvent) => {
    e.preventDefault();
    setExportError(null);
    if (newActionSummary.trim().length < 10) {
      setExportError('Please enter at least 10 characters describing the custody lifecycle action.');
      return;
    }

    const nextStage: RawCustodyStage = {
      stageIndex: activeCase.stages.length + 1,
      phase: newPhase,
      timestampUtc: new Date().toISOString(),
      custodian: newCustodian.trim() || 'SOC Forensic Custodian',
      systemRef: newSystemRef.trim() || 'AegisCore SOC',
      actionSummary: newActionSummary.trim(),
      artifactRef:
        newArtifactRef.trim() ||
        `custody://${activeCase.incidentId}/stage_${activeCase.stages.length + 1}.log`,
    };

    setCases((prev) =>
      prev.map((c) =>
        c.incidentId === activeCase.incidentId
          ? {
              ...c,
              status: newPhase === 'FINAL_RESOLUTION' ? 'RESOLVED' : c.status,
              stages: [...c.stages, nextStage],
            }
          : c
      )
    );
    setTamperedStageIndex(null);
    setNewActionSummary('');
    setNewArtifactRef('');

    // If signed in, also commit this stage atomically to PostgreSQL forensic_ledger_entries
    if (user) {
      try {
        const idToken = await user.getIdToken();
        await fetch('/api/sql/ledger', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({
            incidentId: activeCase.incidentId,
            sectorCode: 'FORENSIC_COC',
            actionType: newPhase,
            summary: `[Stage #${nextStage.stageIndex}] ${nextStage.actionSummary}`,
          }),
        });
      } catch {
        // Non-blocking: SHA-256 chain remains intact in UI and can still be sealed for court PDF
      }
    }
  };

  const handleSignAndExportCourtPdf = async () => {
    setIsExporting(true);
    setExportError(null);
    try {
      const res = await fetch('/api/forensics/sign-custody-chain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incidentId: activeCase.incidentId,
          caseDocket: `COURT-COC-${activeCase.incidentId}`,
          custodianName: user?.displayName || newCustodian || 'Lead DFIR Custodian',
          jurisdiction: activeCase.jurisdiction,
          blocks: hashedChain.map((b) => ({
            stageIndex: b.stageIndex,
            phase: b.phase,
            timestampUtc: b.timestampUtc,
            custodian: b.custodian,
            systemRef: b.systemRef,
            actionSummary: b.actionSummary,
            artifactRef: b.artifactRef,
            prevHash: b.prevHash,
            blockHash: b.blockHash,
          })),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || `Signing endpoint returned HTTP ${res.status}`);
      }

      const att: ChainSealReceipt = data.attestation;
      setLastReceipt(att);

      const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
      const pageW = doc.internal.pageSize.getWidth();
      const marginX = 36;
      const contentW = pageW - marginX * 2;

      doc.setFillColor(15, 23, 42);
      doc.rect(0, 0, pageW, 82, 'F');
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(13.5);
      doc.setTextColor(248, 250, 252);
      doc.text('FORENSIC CHAIN OF CUSTODY — DIGITALLY SIGNED COURT EVIDENCE', marginX, 32);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(148, 163, 184);
      doc.text(
        `Incident: ${activeCase.incidentId}  |  Status: ${activeCase.status}  |  Standard: ${activeCase.jurisdiction}`,
        marginX,
        50
      );
      doc.text(
        `Seal ID: ${att.sealId}  |  Signed UTC: ${att.signedAtUtc.replace('T', ' ').slice(0, 19)}Z  |  Chain Integrity: ${att.chainValid ? 'VERIFIED INTACT' : 'TAMPERING DETECTED'}`,
        marginX,
        66
      );

      // Digital Signature & SHA-256 Root Box
      let y = 98;
      doc.setFillColor(248, 250, 252);
      doc.setDrawColor(148, 163, 184);
      doc.roundedRect(marginX, y, contentW, 110, 4, 4, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.2);
      doc.setTextColor(15, 23, 42);
      doc.text('CRYPTOGRAPHIC HASH-CHAIN ROOT & ED25519 DIGITAL SIGNATURE', marginX + 10, y + 16);

      doc.setFont('courier', 'normal');
      doc.setFontSize(7.4);
      doc.setTextColor(30, 41, 59);
      const sigLines = [
        `Incident Title      : ${activeCase.title}`,
        `Terminal Block Hash : ${terminalHash}`,
        `Chain Root SHA-256  : ${att.chainRootSha256}`,
        `Chain Root SHA3-256 : ${att.chainRootSha3}`,
        `Ed25519 Signature   : ${att.ed25519SignatureBase64.slice(0, 68)}...`,
        `Signer Key ID       : ${att.signerKeyId}  |  TSA: ${att.rfc3161Imprint}`,
      ];
      sigLines.forEach((line, idx) => {
        doc.text(line, marginX + 10, y + 32 + idx * 12);
      });

      y += 126;

      autoTable(doc, {
        startY: y,
        margin: { left: marginX, right: marginX },
        head: [['#', 'Lifecycle Phase', 'UTC Timestamp', 'Custodian & System', 'Action & Artifact', 'Prev / Block SHA-256']],
        body: hashedChain.map((b) => [
          `#${b.stageIndex}`,
          PHASE_LABELS[b.phase],
          b.timestampUtc.replace('T', '\n').slice(0, 19) + 'Z',
          `${b.custodian}\n(${b.systemRef})`,
          `${b.actionSummary}\nRef: ${b.artifactRef}`,
          `P: ${b.prevHash.slice(0, 14)}...\nB: ${b.blockHash.slice(0, 14)}...\n${b.linkValid ? 'VALID' : 'BROKEN'}`,
        ]),
        theme: 'grid',
        styles: { fontSize: 6.9, cellPadding: 4, textColor: [30, 41, 59], overflow: 'linebreak' },
        headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
        columnStyles: {
          0: { cellWidth: 24, font: 'courier', halign: 'center' },
          1: { cellWidth: 78 },
          2: { cellWidth: 66, font: 'courier' },
          3: { cellWidth: 96 },
          5: { cellWidth: 88, font: 'courier', fontSize: 6.4 },
        },
      });

      const finalY =
        ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY || 420) +
        20;
      const signY = finalY > 710 ? (doc.addPage(), 48) : finalY;

      doc.setDrawColor(148, 163, 184);
      doc.setFillColor(248, 250, 252);
      doc.roundedRect(marginX, signY, contentW, 80, 4, 4, 'FD');
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9);
      doc.setTextColor(15, 23, 42);
      doc.text('JUDICIAL CUSTODY ATTESTATION & COURT FILING SIGN-OFF', marginX + 10, signY + 16);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(51, 65, 85);
      doc.text('Forensic Custodian Signature: _____________________________   Date (UTC): ______________', marginX + 10, signY + 38);
      doc.text('Magistrate / Counsel / Commissaire de Justice Verification: ____________________________', marginX + 10, signY + 60);

      doc.save(
        `AegisCore-ChainOfCustody-${activeCase.incidentId}-${new Date().toISOString().slice(0, 10)}.pdf`
      );
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to sign and export court report.');
    } finally {
      setIsExporting(false);
    }
  };

  const handleExportChainJson = () => {
    const bundle = {
      incidentId: activeCase.incidentId,
      title: activeCase.title,
      jurisdiction: activeCase.jurisdiction,
      chainIntact: isChainIntact,
      genesisHash: GENESIS_HASH,
      terminalHash,
      lastServerAttestation: lastReceipt,
      blocks: hashedChain,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-ChainOfCustody-${activeCase.incidentId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
            ISO/IEC 27037 · EU eIDAS Art. 41 · SHA-256 Hash Chain · Ed25519 Digital Signatures
          </div>
          <h1 className="text-2xl font-bold text-slate-100 mt-0.5 flex items-center gap-2.5">
            <Link2 className="w-6 h-6 text-cyan-400 shrink-0" />
            <span>Forensic Chain of Custody</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Tracks every incident lifecycle stage from initial detection to final resolution in a tamper-evident SHA-256 hash chain, producing Ed25519 digitally signed court-admissible evidence reports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={handleExportChainJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
          >
            <FileJson className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Hash Chain JSON</span>
          </button>

          <button
            type="button"
            disabled={isExporting}
            onClick={() => void handleSignAndExportCourtPdf()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-amber-400 hover:bg-amber-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            {isExporting ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Download className="w-3.5 h-3.5" />
            )}
            <span>{isExporting ? 'Signing Court Report...' : 'Sign & Export Court Evidence PDF'}</span>
          </button>
        </div>
      </div>

      {/* Incident Case Switcher + Chain Integrity Strip */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2.5">
          <div className="text-[11px] font-mono uppercase text-slate-400">
            Select Incident Lifecycle Docket
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            {cases.map((c) => {
              const active = c.incidentId === activeCase.incidentId;
              return (
                <button
                  key={c.incidentId}
                  type="button"
                  onClick={() => {
                    setSelectedIncidentId(c.incidentId);
                    setTamperedStageIndex(null);
                    setLastReceipt(null);
                  }}
                  className={`text-left p-3 rounded-lg border transition-colors ${
                    active
                      ? 'bg-slate-800 border-cyan-500/60'
                      : 'bg-slate-950 border-slate-800 hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-cyan-300 font-semibold">{c.incidentId}</span>
                    <span
                      className={
                        c.status === 'RESOLVED' ? 'text-emerald-400' : 'text-amber-300'
                      }
                    >
                      {c.status}
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-100 mt-1 line-clamp-1">
                    {c.title}
                  </div>
                  <div className="text-[10px] font-mono text-slate-500 mt-1 tabular-nums">
                    {c.stages.length} chained custody blocks
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
          <div className="space-y-1">
            <div className="text-[11px] font-mono uppercase text-slate-400">
              SHA-256 Chain Verification Status
            </div>
            <div className="flex items-center gap-2">
              {isChainIntact ? (
                <>
                  <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                  <span className="text-sm font-bold text-emerald-300 font-mono">
                    INTACT · {hashedChain.length}/{hashedChain.length} LINKS VALID
                  </span>
                </>
              ) : (
                <>
                  <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
                  <span className="text-sm font-bold text-rose-300 font-mono">
                    TAMPER DETECTED · CHAIN BROKEN
                  </span>
                </>
              )}
            </div>
            <div className="text-[11px] font-mono text-slate-400 truncate">
              Head: {terminalHash.slice(0, 28)}...
            </div>
          </div>

          <div className="flex items-center gap-2">
            {tamperedStageIndex !== null ? (
              <button
                type="button"
                onClick={() => setTamperedStageIndex(null)}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-700 text-xs font-mono text-emerald-200"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Restore Verified Intact Chain</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setTamperedStageIndex(Math.min(1, Math.max(0, hashedChain.length - 1)))}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-amber-300"
              >
                <Fingerprint className="w-3.5 h-3.5" />
                <span>Simulate Block Tamper Audit</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {exportError && (
        <div className="p-3 rounded-xl bg-rose-950/50 border border-rose-800 text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{exportError}</span>
        </div>
      )}

      {lastReceipt && (
        <div className="p-4 rounded-xl bg-emerald-950/35 border border-emerald-800/80 space-y-1.5 font-mono text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-300 font-semibold">
            <span className="flex items-center gap-1.5">
              <Scale className="w-4 h-4 text-emerald-400" />
              <span>Court Evidence PDF Digitally Signed &amp; Downloaded ({lastReceipt.sealId})</span>
            </span>
            <span className="text-[11px] text-slate-400">{lastReceipt.signerKeyId}</span>
          </div>
          <div className="text-[11px] text-slate-300 truncate">
            Root SHA-256: {lastReceipt.chainRootSha256}
          </div>
          <div className="text-[11px] text-amber-300 truncate">
            Ed25519 Signature: {lastReceipt.ed25519SignatureBase64.slice(0, 72)}...
          </div>
        </div>
      )}

      {/* Main Two-Column Chain Timeline & Append Stage Form */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Hash-Chained Incident Lifecycle Timeline */}
        <section className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Cryptographic Custody Chain — {activeCase.incidentId}
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {activeCase.title} · {activeCase.jurisdiction}
              </p>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Genesis: 0x0000...0000
            </span>
          </div>

          <div className="space-y-3">
            {hashedChain.map((blk, idx) => (
              <div
                key={`${activeCase.incidentId}-${blk.stageIndex}`}
                className={`p-4 rounded-xl border space-y-2.5 ${
                  blk.linkValid
                    ? 'bg-slate-950 border-slate-800'
                    : 'bg-rose-950/35 border-rose-700/90'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-cyan-300 font-bold">BLOCK #{blk.stageIndex}</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-slate-200 font-semibold">
                      {PHASE_LABELS[blk.phase]}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="text-slate-400">
                      {blk.timestampUtc.replace('T', ' ').slice(0, 19)}Z
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={
                        blk.linkValid
                          ? 'text-emerald-400 font-semibold'
                          : 'text-rose-400 font-semibold'
                      }
                    >
                      {blk.linkValid ? 'SHA-256 LINK VERIFIED' : 'HASH MISMATCH DETECTED'}
                    </span>
                    {!blk.tampered && tamperedStageIndex === null && (
                      <button
                        type="button"
                        onClick={() => setTamperedStageIndex(idx)}
                        className="text-[10px] text-slate-500 hover:text-amber-300 underline"
                      >
                        Test Tamper
                      </button>
                    )}
                  </div>
                </div>

                <div className="text-xs text-slate-200 leading-relaxed">{blk.actionSummary}</div>

                <div className="text-[11px] text-slate-400 flex flex-wrap items-center gap-3">
                  <span>
                    <strong className="text-slate-300">Custodian:</strong> {blk.custodian}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">
                    <strong className="text-slate-300">System:</strong> {blk.systemRef}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-cyan-300/90 truncate max-w-full">
                    {blk.artifactRef}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5 pt-2 border-t border-slate-800/80 font-mono text-[10px]">
                  <div className="truncate text-slate-400">
                    <span className="text-slate-500">Prev SHA-256: </span>
                    {blk.prevHash}
                  </div>
                  <div className="truncate text-emerald-300">
                    <span className="text-slate-500">Block SHA-256: </span>
                    {blk.blockHash}
                  </div>
                  {!blk.linkValid && blk.recomputedHash && (
                    <div className="md:col-span-2 truncate text-rose-300">
                      <span className="text-rose-400 font-semibold">Recomputed (Tampered): </span>
                      {blk.recomputedHash}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Right: Append New Custody Stage Block */}
        <section className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">Append Custody Lifecycle Block</h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Cryptographically chains to head hash {terminalHash.slice(0, 12)}...
              </p>
            </div>
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
          </div>

          <form onSubmit={(e) => void handleAppendStage(e)} className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-slate-300 font-medium">Incident Lifecycle Phase</span>
              <select
                value={newPhase}
                onChange={(e) => setNewPhase(e.target.value as CustodyPhase)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
              >
                {(Object.keys(PHASE_LABELS) as CustodyPhase[]).map((phase) => (
                  <option key={phase} value={phase}>
                    {PHASE_LABELS[phase]}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-slate-300 font-medium">Custodian / Authorized Officer</span>
              <input
                type="text"
                value={newCustodian}
                onChange={(e) => setNewCustodian(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-slate-300 font-medium">Source Host / Evidence System</span>
              <input
                type="text"
                value={newSystemRef}
                onChange={(e) => setNewSystemRef(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-slate-300 font-medium">Custody Action &amp; Forensic Findings</span>
              <textarea
                rows={4}
                value={newActionSummary}
                onChange={(e) => setNewActionSummary(e.target.value)}
                placeholder="Describe containment, evidence transfer, verification, or legal closure action..."
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 leading-relaxed focus:outline-none focus:border-cyan-400"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-slate-300 font-medium">Artifact URI / File Reference</span>
              <input
                type="text"
                value={newArtifactRef}
                onChange={(e) => setNewArtifactRef(e.target.value)}
                placeholder="e.g. dossier://ANSSI-2026/closure_report.pdf"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
              />
            </label>

            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-1.5 py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold transition-colors"
            >
              <Plus className="w-4 h-4" />
              <span>Hash &amp; Append Custody Block</span>
            </button>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-400 flex items-start gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>
                Every appended block is SHA-256 linked to the preceding block hash and cryptographically signed with Ed25519 upon court PDF export.
              </span>
            </div>
          </form>
        </section>
      </div>
    </div>
  );
};
