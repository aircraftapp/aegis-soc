import React, { useState, useEffect } from 'react';
import { 
  ArrowRightLeft, 
  ShieldCheck, 
  ShieldAlert, 
  Binary, 
  Lock, 
  Unlock, 
  FileCheck, 
  FileX, 
  UploadCloud, 
  Radio, 
  Cpu, 
  Zap, 
  AlertTriangle, 
  CheckCircle2, 
  RefreshCw, 
  Play, 
  Flame, 
  Skull, 
  Terminal, 
  Download, 
  FileText,
  Activity,
  Layers,
  Sparkles,
  Key,
  Clock,
  X,
  AlertCircle
} from 'lucide-react';
import { PqcTunnelLifespanDashboard } from './PqcTunnelLifespanDashboard';
import {
  NozomiGuardianTelemetryPanel,
  NozomiScadaAnomaly,
} from './NozomiGuardianTelemetryPanel';

interface OtItPqcFileGatewayProps {
  onBlockScadaSourceIp?: (entry: {
    ip: string;
    protocol: string;
    functionCode: string;
    severity: 'critical' | 'high' | 'medium';
    reason: string;
  }) => void;
}

export type TransferDirection = 'IT_TO_OT' | 'OT_TO_IT';

export interface PqcTransferRecord {
  id: string;
  timestamp: string;
  direction: TransferDirection;
  fileName: string;
  fileSize: string;
  payloadType: 'PLC_FIRMWARE' | 'SCADA_RECIPE' | 'HISTORIAN_LOGS' | 'ENGINEERING_TOOL' | 'CRASH_DUMP';
  fileHash: string;
  pqcKemAlgorithm: string;
  pqcCiphertextToken: string;
  pqcSignatureAlgorithm: string;
  pqcSignatureToken: string;
  clamAvScanResult: string;
  yaraMatchedRules: string[];
  cdrStatus: string;
  diodeStatus: 'OPTICAL_LINK_TRANSMITTED' | 'DIODE_ISOLATED';
  status: 'CLEAN_APPROVED' | 'QUARANTINED_BLOCKED' | 'MANUALLY_RELEASED_OVERRIDE';
  quarantineReason?: string;
  threatDetails?: string;
  sourcePurdueLevel: string;
  targetPurdueLevel: string;
}

const INITIAL_TRANSFERS: PqcTransferRecord[] = [
  {
    id: 'PQC-TX-8491A',
    timestamp: '06:48:12',
    direction: 'IT_TO_OT',
    fileName: 's7_1500_firmware_v3.2.1.bin',
    fileSize: '4.8 MB',
    payloadType: 'PLC_FIRMWARE',
    fileHash: 'sha256:8f4c2e1b9a7d30f4e5c6a1b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2',
    pqcKemAlgorithm: 'ML-KEM-768 (Kyber-768 / FIPS 203)',
    pqcCiphertextToken: '0x9fa1c74e8b3210dd...42b9e1',
    pqcSignatureAlgorithm: 'ML-DSA-65 (Dilithium-3 / FIPS 204)',
    pqcSignatureToken: '0x7b40ae19dc3f...8921cf',
    clamAvScanResult: 'Clean. No viral patterns detected in binary stream.',
    yaraMatchedRules: [],
    cdrStatus: 'COMPLETED (Firmware ELF headers verified, padding normalized)',
    diodeStatus: 'OPTICAL_LINK_TRANSMITTED',
    status: 'CLEAN_APPROVED',
    sourcePurdueLevel: 'Level 4 (IT Enterprise)',
    targetPurdueLevel: 'Level 2 (PLC Subnet 10.240.12.0/24)',
  },
  {
    id: 'PQC-TX-7920B',
    timestamp: '06:42:55',
    direction: 'IT_TO_OT',
    fileName: 'scada_recipe_reactor_batch_malformed.json',
    fileSize: '340 KB',
    payloadType: 'SCADA_RECIPE',
    fileHash: 'sha256:3a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b',
    pqcKemAlgorithm: 'ML-KEM-768 (Kyber-768 / FIPS 203)',
    pqcCiphertextToken: '0x12a9bc74df3011ee...99a0ef',
    pqcSignatureAlgorithm: 'ML-DSA-65 (Dilithium-3 / FIPS 204)',
    pqcSignatureToken: '0x43b2f09a12c8...ef71aa',
    clamAvScanResult: 'Heuristic Warning: Abnormal structural injection in engineering JSON format.',
    yaraMatchedRules: ['ICS_Modbus_Coil_Override_FC05', 'SCADA_Recipe_Memory_Patch'],
    cdrStatus: 'HALTED_ON_QUARANTINE',
    diodeStatus: 'DIODE_ISOLATED',
    status: 'QUARANTINED_BLOCKED',
    quarantineReason: 'YARA matched unauthorized Modbus Force Single Coil (FC05) command sequence attempting actuator valve override.',
    threatDetails: 'Detected hidden parameter payload: `{"modbus_fc": 5, "coil_addr": 104, "force_value": 0xFF00, "bypass_interlock": true}`',
    sourcePurdueLevel: 'Level 4 (Contractor VPN)',
    targetPurdueLevel: 'Level 2 (Reactor Plant)',
  },
  {
    id: 'PQC-TX-6104C',
    timestamp: '06:35:10',
    direction: 'OT_TO_IT',
    fileName: 'turbines_historian_telemetry_q4.csv',
    fileSize: '18.4 MB',
    payloadType: 'HISTORIAN_LOGS',
    fileHash: 'sha256:7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f',
    pqcKemAlgorithm: 'ML-KEM-768 (Kyber-768 / FIPS 203)',
    pqcCiphertextToken: '0x88cfa103ef29...54ab01',
    pqcSignatureAlgorithm: 'ML-DSA-65 (Dilithium-3 / FIPS 204)',
    pqcSignatureToken: '0x2194bce871fa...3209dd',
    clamAvScanResult: 'Clean. Verified ASCII structured telemetry metrics.',
    yaraMatchedRules: [],
    cdrStatus: 'COMPLETED (CSV delimiters sanitized, executable macros stripped)',
    diodeStatus: 'OPTICAL_LINK_TRANSMITTED',
    status: 'CLEAN_APPROVED',
    sourcePurdueLevel: 'Level 3 (Industrial Historian)',
    targetPurdueLevel: 'Level 4 (Enterprise Data Lake)',
  },
  {
    id: 'PQC-TX-5519D',
    timestamp: '06:21:40',
    direction: 'IT_TO_OT',
    fileName: 'siemens_tia_hotfix_infected.exe',
    fileSize: '12.2 MB',
    payloadType: 'ENGINEERING_TOOL',
    fileHash: 'sha256:5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c',
    pqcKemAlgorithm: 'ML-KEM-768 (Kyber-768 / FIPS 203)',
    pqcCiphertextToken: '0x65aa71efbc89...1109ff',
    pqcSignatureAlgorithm: 'ML-DSA-65 (Dilithium-3 / FIPS 204)',
    pqcSignatureToken: '0x9920efbc134a...fa0871',
    clamAvScanResult: 'FOUND: Win.Trojan.Industroyer2-9941.Gen (CRITICAL)',
    yaraMatchedRules: ['APT_Sandworm_Industroyer2_Payload', 'ICS_IEC104_Malformed_ASDU'],
    cdrStatus: 'HALTED_ON_QUARANTINE',
    diodeStatus: 'DIODE_ISOLATED',
    status: 'QUARANTINED_BLOCKED',
    quarantineReason: 'High-risk executable containing weaponized Industroyer2 electrical substation wiper bytecode.',
    threatDetails: 'Binary contains hardcoded IEC 60870-104 target substation RTU addresses and destructive file shredding routine.',
    sourcePurdueLevel: 'Level 4 (Engineering Share)',
    targetPurdueLevel: 'Level 2/3 (Substation HMI)',
  }
];

export const OtItPqcFileGateway: React.FC<OtItPqcFileGatewayProps> = ({
  onBlockScadaSourceIp,
}) => {
  const [transfers, setTransfers] = useState<PqcTransferRecord[]>(INITIAL_TRANSFERS);
  const [direction, setDirection] = useState<TransferDirection>('IT_TO_OT');
  const [isProcessing, setIsProcessing] = useState<boolean>(false);
  const [activeStage, setActiveStage] = useState<number>(0);
  const [selectedTransfer, setSelectedTransfer] = useState<PqcTransferRecord | null>(INITIAL_TRANSFERS[1]);
  const [activeTab, setActiveTab] = useState<'console' | 'quarantine' | 'pqc_manifest'>('console');
  
  // Custom file upload simulation state
  const [customFileName, setCustomFileName] = useState('');
  const [isAttackSimulated, setIsAttackSimulated] = useState(false);

  // Quarantine release modal state
  const [isReleaseModalOpen, setIsReleaseModalOpen] = useState(false);
  const [releasePasscode, setReleasePasscode] = useState('');
  const [releaseNote, setReleaseNote] = useState('');

  // Real-time PQC handshake overhead & active key rotation state
  const [keyEpoch, setKeyEpoch] = useState<number>(1049);
  const [secondsUntilRotation, setSecondsUntilRotation] = useState<number>(842); // 14m 02s
  const [entropyLevel, setEntropyLevel] = useState<number>(99.98);
  const [lastRotated, setLastRotated] = useState<string>('06:45:00');
  const [currentPublicKeyFingerprint, setCurrentPublicKeyFingerprint] = useState<string>('SHA3-256:7f9a88c1b2d04e5f...99a0ef');
  const [isReSeeding, setIsReSeeding] = useState<boolean>(false);
  const [reSeedSuccessNotice, setReSeedSuccessNotice] = useState<string | null>(null);

  // Quantum-resistant encryption handshake overhead & degradation monitoring state
  const [handshakeLatencyMs, setHandshakeLatencyMs] = useState<number>(1.72);
  const [overheadPercent, setOverheadPercent] = useState<number>(3.4);
  const [criticalThresholdMs, setCriticalThresholdMs] = useState<number>(3.00); // Critical overhead threshold (3.00 ms or >10% overhead)
  const [simulatedHighLatency, setSimulatedHighLatency] = useState<boolean>(false);
  const [isDegradationBannerDismissed, setIsDegradationBannerDismissed] = useState<boolean>(false);

  // Calculated degradation status
  const isOverheadCritical = handshakeLatencyMs >= criticalThresholdMs || overheadPercent >= 10.0;
  const isSecurityDegraded = isOverheadCritical && !isDegradationBannerDismissed;

  // Live timer for key rotation countdown
  useEffect(() => {
    const timer = setInterval(() => {
      setSecondsUntilRotation(prev => {
        if (prev <= 1) {
          setKeyEpoch(k => k + 1);
          setLastRotated(new Date().toTimeString().split(' ')[0]);
          return 900;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  // Force PQC key rotation handler (suggested remedy for security degradation)
  const handleForceKeyRotation = () => {
    setIsReSeeding(true);
    setTimeout(() => {
      const newEpoch = keyEpoch + 1;
      const newFp = 'SHA3-256:' + Array.from({ length: 16 }, () => Math.floor(Math.random() * 16).toString(16)).join('') + '...' + Math.floor(Math.random() * 9000 + 1000).toString(16);
      setKeyEpoch(newEpoch);
      setCurrentPublicKeyFingerprint(newFp);
      setSecondsUntilRotation(900);
      setLastRotated(new Date().toTimeString().split(' ')[0]);
      
      // Restoring nominal latency and clearing degradation condition
      setHandshakeLatencyMs(1.68);
      setOverheadPercent(3.1);
      setEntropyLevel(99.99);
      setSimulatedHighLatency(false);
      setIsDegradationBannerDismissed(false);
      setIsReSeeding(false);
      
      setReSeedSuccessNotice(`Epoch #${newEpoch} key pair generated via Quantum TRNG. Handshake overhead restored to nominal (1.68 ms / +3.1%). Security degradation resolved.`);
      setTimeout(() => setReSeedSuccessNotice(null), 5000);
    }, 600);
  };

  // Toggle simulation of high quantum latency / TRNG entropy exhaustion
  const handleToggleSimulateLatencySpike = () => {
    if (simulatedHighLatency) {
      setHandshakeLatencyMs(1.72);
      setOverheadPercent(3.4);
      setEntropyLevel(99.98);
      setSimulatedHighLatency(false);
    } else {
      setHandshakeLatencyMs(4.86); // Exceeds 3.00ms critical threshold
      setOverheadPercent(18.2); // Exceeds 10% critical threshold
      setEntropyLevel(64.2);
      setSimulatedHighLatency(true);
      setIsDegradationBannerDismissed(false);
    }
  };

  const formatCountdown = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}m ${s < 10 ? '0' : ''}${s}s`;
  };

  // Pipeline simulation stages:
  // 1: Ingress & PQC Decapsulation (Kyber-768)
  // 2: ClamAV Virus Scan (CVD definitions)
  // 3: YARA OT/ICS Rule Inspection
  // 4: CDR Sanitization
  // 5: Hardware Data Diode Optical Forward / Quarantine

  const handleSimulateTransfer = async (
    name: string,
    size: string,
    type: PqcTransferRecord['payloadType'],
    simulatedAttack: boolean
  ) => {
    setIsProcessing(true);
    setActiveStage(1);

    try {
      // Step through stages visually
      await new Promise(r => setTimeout(r, 600));
      setActiveStage(2);
      await new Promise(r => setTimeout(r, 700));
      setActiveStage(3);
      await new Promise(r => setTimeout(r, 600));
      setActiveStage(4);
      await new Promise(r => setTimeout(r, 500));
      setActiveStage(5);

      const res = await fetch('/api/pqc-gateway/transfer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileName: name,
          fileSize: size,
          direction,
          payloadType: type,
          isSimulatedAttack: simulatedAttack,
        }),
      });

      let newRecord: PqcTransferRecord;

      if (res.ok) {
        const data = await res.json();
        newRecord = {
          id: data.transferId,
          timestamp: new Date().toTimeString().split(' ')[0],
          direction: data.direction,
          fileName: data.fileName,
          fileSize: data.fileSize,
          payloadType: data.payloadType,
          fileHash: data.fileHash,
          pqcKemAlgorithm: data.pqcArtifacts.kemAlgorithm,
          pqcCiphertextToken: data.pqcArtifacts.ciphertextToken.substring(0, 20) + '...',
          pqcSignatureAlgorithm: data.pqcArtifacts.signatureAlgorithm,
          pqcSignatureToken: data.pqcArtifacts.dilithiumSignature.substring(0, 20) + '...',
          clamAvScanResult: data.inspectionPipeline.clamAvScan.output,
          yaraMatchedRules: data.inspectionPipeline.yaraEngine.matchedRules,
          cdrStatus: data.inspectionPipeline.cdrSanitization,
          diodeStatus: data.inspectionPipeline.hardwareDiodeStatus,
          status: data.status,
          quarantineReason: data.quarantineReason,
          threatDetails: data.threatDetails,
          sourcePurdueLevel: direction === 'IT_TO_OT' ? 'Level 4 (IT Enterprise)' : 'Level 2/3 (OT Cell)',
          targetPurdueLevel: direction === 'IT_TO_OT' ? 'Level 2/3 (OT SCADA/PLC)' : 'Level 4 (IT Repository)',
        };
      } else {
        // Fallback local generation if server offline
        newRecord = {
          id: 'PQC-TX-' + Math.floor(1000 + Math.random() * 9000),
          timestamp: new Date().toTimeString().split(' ')[0],
          direction,
          fileName: name,
          fileSize: size,
          payloadType: type,
          fileHash: 'sha256:' + Math.random().toString(36).substring(2) + '...',
          pqcKemAlgorithm: 'ML-KEM-768 (Kyber-768 / FIPS 203)',
          pqcCiphertextToken: '0x' + Math.random().toString(36).substring(2) + '...',
          pqcSignatureAlgorithm: 'ML-DSA-65 (Dilithium-3 / FIPS 204)',
          pqcSignatureToken: '0x' + Math.random().toString(36).substring(2) + '...',
          clamAvScanResult: simulatedAttack 
            ? 'FOUND: Win.Trojan.Industroyer2-9941.Gen' 
            : 'Clean. No viral patterns detected.',
          yaraMatchedRules: simulatedAttack ? ['ICS_Modbus_Coil_Override_FC05'] : [],
          cdrStatus: simulatedAttack ? 'HALTED_ON_QUARANTINE' : 'COMPLETED',
          diodeStatus: simulatedAttack ? 'DIODE_ISOLATED' : 'OPTICAL_LINK_TRANSMITTED',
          status: simulatedAttack ? 'QUARANTINED_BLOCKED' : 'CLEAN_APPROVED',
          quarantineReason: simulatedAttack ? 'YARA matched unauthorized Modbus Force Single Coil sequence' : undefined,
          sourcePurdueLevel: direction === 'IT_TO_OT' ? 'Level 4 (IT Enterprise)' : 'Level 2/3 (OT Cell)',
          targetPurdueLevel: direction === 'IT_TO_OT' ? 'Level 2/3 (OT SCADA/PLC)' : 'Level 4 (IT Repository)',
        };
      }

      setTransfers(prev => [newRecord, ...prev]);
      setSelectedTransfer(newRecord);
    } catch (err) {
      console.error('Error during PQC file gateway transfer:', err);
    } finally {
      setIsProcessing(false);
      setActiveStage(0);
    }
  };

  const handleReleaseQuarantine = async () => {
    if (!selectedTransfer || !releasePasscode.trim()) return;

    try {
      await fetch('/api/pqc-gateway/release', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          transferId: selectedTransfer.id,
          officerPasscode: releasePasscode,
          authorizationNotes: releaseNote,
        }),
      });

      setTransfers(prev => prev.map(t => {
        if (t.id === selectedTransfer.id) {
          return {
            ...t,
            status: 'MANUALLY_RELEASED_OVERRIDE',
            diodeStatus: 'OPTICAL_LINK_TRANSMITTED',
            quarantineReason: `[OVERRIDDEN] Released by Security Officer (${new Date().toLocaleTimeString()}): ${releaseNote || 'Emergency Operational Override'}`
          };
        }
        return t;
      }));

      setSelectedTransfer(prev => prev ? {
        ...prev,
        status: 'MANUALLY_RELEASED_OVERRIDE',
        diodeStatus: 'OPTICAL_LINK_TRANSMITTED',
        quarantineReason: `[OVERRIDDEN] Released by Security Officer (${new Date().toLocaleTimeString()}): ${releaseNote || 'Emergency Operational Override'}`
      } : null);

      setIsReleaseModalOpen(false);
      setReleasePasscode('');
      setReleaseNote('');
    } catch (err) {
      console.error('Failed to release quarantined payload:', err);
    }
  };

  const quarantinedCount = transfers.filter(t => t.status === 'QUARANTINED_BLOCKED').length;
  const approvedCount = transfers.filter(t => t.status === 'CLEAN_APPROVED').length;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 relative overflow-hidden flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="space-y-2 max-w-3xl">
          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-cyan-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-cyan-400" />
              <span>Post-Quantum Cryptography (PQC) Gateway</span>
            </span>
            <span className="text-slate-600">·</span>
            <span className="text-emerald-400 font-semibold">Unidirectional Optical Diode</span>
            <span className="text-slate-600">·</span>
            <span className="text-slate-400">Purdue Model Levels 1–4</span>
          </div>

          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2">
            <span>OT-to-IT & IT-to-OT Secure Transient File Transfer Gateway</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 font-semibold uppercase">
              Kyber-768 & ClamAV
            </span>
          </h1>

          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            Quantum-safe air-lock file gateway enforcing NIST FIPS 203 (ML-KEM-768) encapsulation and FIPS 204 (ML-DSA-65) digital signatures. Every engineering artifact crosses through an isolated ClamAV antivirus sandbox, ICS YARA rule validator, and deep Content Disarm & Reconstruction (CDR) pipeline before optical diode transit.
          </p>
        </div>

        {/* Direction Switcher & Gateway Health Badges */}
        <div className="flex flex-col gap-3 shrink-0">
          <div className="inline-flex rounded-lg p-1 bg-slate-950 border border-slate-800 text-xs font-mono font-medium">
            <button
              type="button"
              onClick={() => setDirection('IT_TO_OT')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-all ${
                direction === 'IT_TO_OT'
                  ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>IT ➔ OT (Purdue 4 to 2/3)</span>
            </button>
            <button
              type="button"
              onClick={() => setDirection('OT_TO_IT')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-all ${
                direction === 'OT_TO_IT'
                  ? 'bg-purple-500 text-slate-950 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>OT ➔ IT (Purdue 2/3 to 4)</span>
            </button>
          </div>

          <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
            <div className="p-2 rounded-lg bg-slate-950 border border-slate-800 text-center">
              <span className="text-slate-400 block text-[10px]">ClamAV Definitions:</span>
              <strong className="text-emerald-400">CVD-27512 (8.6M)</strong>
            </div>
            <div className="p-2 rounded-lg bg-slate-950 border border-slate-800 text-center">
              <span className="text-slate-400 block text-[10px]">PQC Key Encapsulation:</span>
              <strong className="text-cyan-300">ML-KEM-768</strong>
            </div>
          </div>
        </div>
      </div>

      {/* REAL-TIME STATUS DASHBOARD: Quantum-Resistant Encryption Handshake Overhead & Key Rotation */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 font-sans">
        {/* CRITICAL SECURITY DEGRADATION BANNER */}
        {isSecurityDegraded && (
          <div className="relative overflow-hidden rounded-xl bg-gradient-to-r from-red-950 via-rose-950 to-slate-950 border-2 border-rose-500 p-4 sm:p-5 shadow-[0_0_35px_rgba(244,63,94,0.4)] animate-pulse">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="flex items-start gap-3.5">
                <div className="p-2.5 rounded-lg bg-rose-950 border border-rose-600 text-rose-300 shrink-0 mt-0.5">
                  <AlertTriangle className="w-6 h-6 text-rose-400 animate-bounce" />
                </div>
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-mono font-bold px-2 py-0.5 rounded bg-rose-900/90 text-rose-200 border border-rose-500 uppercase tracking-wider flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-300" />
                      <span>SECURITY DEGRADATION ALERT</span>
                    </span>
                    <span className="text-xs font-mono text-rose-300 font-semibold">
                      // PQC Handshake Overhead Threshold Exceeded
                    </span>
                    <span className="px-1.5 py-0.2 rounded text-[10px] font-mono bg-red-950 text-red-200 border border-red-800">
                      THRESHOLD &gt; {criticalThresholdMs.toFixed(2)} ms
                    </span>
                  </div>

                  <h3 className="text-sm sm:text-base font-bold text-slate-100 flex flex-wrap items-center gap-2">
                    <span>Critical Cryptographic Latency Breach:</span>
                    <span className="text-rose-400 font-mono text-base font-extrabold">{handshakeLatencyMs.toFixed(2)} ms</span>
                    <span className="text-xs font-normal text-rose-200 font-mono">
                      (+{overheadPercent.toFixed(1)}% vs classical baseline · Critical max: {criticalThresholdMs.toFixed(2)} ms)
                    </span>
                  </h3>

                  <p className="text-xs text-rose-200/90 leading-relaxed max-w-3xl">
                    Quantum-resistant ML-KEM-768 lattice reduction delay and ML-DSA-65 signature verification latency have exceeded permissible industrial real-time OT cycle limits (IEC 62443 / NIST SP 800-82r3). High latency jitter introduces potential timeout anomalies for Level 2 PLC communication and optical diode buffer backpressure. Stale ephemeral key reuse or TRNG optical entropy depletion detected.
                  </p>

                  <div className="text-xs text-amber-300 font-semibold pt-1 flex items-center gap-1.5 font-mono">
                    <Key className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    <span>Suggested Action: Immediate Manual Key Rotation recommended to re-seed TRNG quantum entropy pool, clear stale lattice matrices, and restore deterministic sub-2ms throughput.</span>
                  </div>
                </div>
              </div>

              <div className="flex sm:flex-col items-center lg:items-end gap-2.5 shrink-0">
                <button
                  type="button"
                  disabled={isReSeeding}
                  onClick={handleForceKeyRotation}
                  className="w-full px-4 py-2 rounded-lg bg-gradient-to-r from-rose-500 via-rose-600 to-red-600 hover:from-rose-400 hover:to-red-500 active:from-rose-600 active:to-red-700 text-slate-950 font-bold font-mono text-xs shadow-lg transition-all flex items-center justify-center gap-2 disabled:opacity-50 whitespace-nowrap"
                  title="Perform immediate manual key rotation to clear degraded state"
                >
                  <RefreshCw className={`w-4 h-4 ${isReSeeding ? 'animate-spin' : ''}`} />
                  <span>{isReSeeding ? 'Rotating Keys...' : `Rotate Key Now (Epoch #${keyEpoch + 1})`}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setIsDegradationBannerDismissed(true)}
                  className="px-2.5 py-1 text-[11px] font-mono text-rose-300/80 hover:text-rose-100 hover:underline"
                >
                  Dismiss Warning
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2">
              <div className={`p-1.5 rounded-lg border text-cyan-400 ${isOverheadCritical ? 'bg-rose-950 border-rose-800 text-rose-400' : 'bg-cyan-950 border-cyan-800 text-cyan-400'}`}>
                <Key className="w-4 h-4 animate-pulse" />
              </div>
              <div>
                <h2 className="text-sm sm:text-base font-bold text-slate-100 flex items-center gap-2">
                  <span>Quantum-Resistant Handshake Overhead & Active Key Rotation Dashboard</span>
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded uppercase border ${
                    isOverheadCritical
                      ? 'bg-rose-950 text-rose-300 border-rose-800 animate-pulse'
                      : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  }`}>
                    {isOverheadCritical ? 'Degraded Overhead' : 'Key Synchronized'}
                  </span>
                </h2>
                <p className="text-xs text-slate-400 mt-0.5 font-mono">
                  Real-time microsecond benchmarking of NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65) hardware cryptographic overhead
                </p>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {/* Quick Simulation Toggle to induce/clear degradation for auditing */}
            <button
              type="button"
              onClick={handleToggleSimulateLatencySpike}
              className={`px-2.5 py-1.5 rounded-lg border font-mono text-xs font-semibold transition-all flex items-center gap-1.5 ${
                simulatedHighLatency
                  ? 'bg-rose-950/80 text-rose-300 border-rose-700 hover:bg-rose-900'
                  : 'bg-slate-950 hover:bg-slate-850 text-slate-400 hover:text-slate-200 border-slate-800'
              }`}
              title="Toggle simulated quantum handshake latency overhead spike to test degradation alerts"
            >
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              <span>{simulatedHighLatency ? 'Reset Latency Spike' : 'Simulate Overhead Spike'}</span>
            </button>

            <button
              type="button"
              disabled={isReSeeding}
              onClick={handleForceKeyRotation}
              className="px-3 py-1.5 rounded-lg bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 hover:border-cyan-600 font-mono text-xs font-semibold transition-all flex items-center gap-1.5 disabled:opacity-50"
              title="Trigger immediate quantum TRNG entropy re-seed and generate new session key pair"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isReSeeding ? 'animate-spin' : ''}`} />
              <span>{isReSeeding ? 'Re-Seeding Entropy...' : 'Force PQC Key Re-Seed'}</span>
            </button>
          </div>
        </div>

        {reSeedSuccessNotice && (
          <div className="p-2.5 rounded-lg bg-emerald-950/80 border border-emerald-700 text-emerald-200 text-xs font-mono flex items-center gap-2 animate-fadeIn">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{reSeedSuccessNotice}</span>
          </div>
        )}

        {/* Dashboard Metrics Grid: Handshake Latencies + Key Rotation Status */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
          {/* Card 1: Key Rotation Epoch & Countdown */}
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5 relative overflow-hidden">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span className="flex items-center gap-1">
                <Clock className="w-3.5 h-3.5 text-cyan-400" />
                <span>Active Key Epoch</span>
              </span>
              <span className="text-cyan-400 font-bold">#{keyEpoch}</span>
            </div>
            <div className="text-xl font-bold text-slate-100 tabular-nums">
              {formatCountdown(secondsUntilRotation)}
            </div>
            <div className="text-[10px] text-slate-400 flex items-center justify-between">
              <span>Next Rotation Countdown</span>
              <span className="text-emerald-400 font-semibold">900s Cycle</span>
            </div>
            {/* Progress Bar */}
            <div className="w-full bg-slate-900 rounded-full h-1 mt-1 overflow-hidden">
              <div 
                className="bg-cyan-400 h-full rounded-full transition-all duration-1000"
                style={{ width: `${(secondsUntilRotation / 900) * 100}%` }}
              />
            </div>
          </div>

          {/* Card 2: Quantum-Resistant Handshake Latency */}
          <div className={`p-3.5 rounded-xl space-y-1.5 border transition-all ${
            isOverheadCritical 
              ? 'bg-rose-950/30 border-rose-600 shadow-[0_0_15px_rgba(244,63,94,0.2)]' 
              : 'bg-slate-950 border-slate-800'
          }`}>
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span className="flex items-center gap-1">
                <Zap className={`w-3.5 h-3.5 ${isOverheadCritical ? 'text-rose-400' : 'text-amber-400'}`} />
                <span>Handshake Latency</span>
              </span>
              <span className={`font-bold ${isOverheadCritical ? 'text-rose-400 animate-pulse' : 'text-amber-400'}`}>
                {handshakeLatencyMs.toFixed(2)} ms
              </span>
            </div>
            <div className="text-xl font-bold text-slate-100 tabular-nums flex items-baseline gap-2">
              <span className={isOverheadCritical ? 'text-rose-400 font-extrabold' : 'text-slate-100'}>
                +{overheadPercent.toFixed(1)}%
              </span>
              <span className="text-xs font-normal text-slate-400">vs Classical</span>
            </div>
            <div className="text-[10px] flex items-center justify-between">
              <span className="text-slate-400">Critical Max: {criticalThresholdMs.toFixed(2)} ms</span>
              <span className={`font-bold px-1 rounded text-[9px] ${
                isOverheadCritical ? 'bg-rose-950 text-rose-300 border border-rose-800' : 'text-emerald-400'
              }`}>
                {isOverheadCritical ? 'DEGRADED' : 'NOMINAL'}
              </span>
            </div>
          </div>

          {/* Card 3: Cryptographic Envelope Expansion */}
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span className="flex items-center gap-1">
                <Binary className="w-3.5 h-3.5 text-purple-400" />
                <span>PQC Key & Token Size</span>
              </span>
              <span className="text-purple-400 font-bold">1,088 B</span>
            </div>
            <div className="text-xl font-bold text-slate-100 tabular-nums">
              1,184 <span className="text-xs font-normal text-slate-400">Bytes PubKey</span>
            </div>
            <div className="text-[10px] text-slate-400">
              Ciphertext: 1,088 B · Dilithium Sig: 3,293 B
            </div>
          </div>

          {/* Card 4: Quantum True Entropy Pool */}
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
            <div className="flex items-center justify-between text-slate-400 text-[11px]">
              <span className="flex items-center gap-1">
                <Radio className="w-3.5 h-3.5 text-emerald-400" />
                <span>QRNG Entropy Pool</span>
              </span>
              <span className="text-emerald-400 font-bold">{entropyLevel}%</span>
            </div>
            <div className="text-xl font-bold text-emerald-300 tabular-nums">
              TRNG OPTICAL
            </div>
            <div className="text-[10px] text-slate-400">
              Vacuum fluctuation noise generator
            </div>
          </div>
        </div>

        {/* Detailed Handshake Stage Micro-Benchmark Breakdown Strip */}
        <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 font-mono text-xs flex flex-wrap items-center justify-between gap-3 text-slate-300">
          <div className="flex flex-wrap items-center gap-4 text-[11px]">
            <div>
              <span className="text-slate-400">ML-KEM-768 Encap:</span>{' '}
              <strong className="text-cyan-300">0.38 ms</strong>
            </div>
            <div>
              <span className="text-slate-400">ML-KEM-768 Decap:</span>{' '}
              <strong className="text-cyan-300">0.42 ms</strong>
            </div>
            <div>
              <span className="text-slate-400">ML-DSA-65 Sign:</span>{' '}
              <strong className="text-purple-300">0.64 ms</strong>
            </div>
            <div>
              <span className="text-slate-400">ML-DSA-65 Verify:</span>{' '}
              <strong className="text-purple-300">0.28 ms</strong>
            </div>
            <div>
              <span className="text-slate-400">Optical Diode Latency:</span>{' '}
              <strong className="text-emerald-400">&lt; 0.05 ms</strong>
            </div>
          </div>

          <div className="text-[10px] text-slate-400 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
            <span>Active Ephemeral Fingerprint: <strong className="text-slate-200">{currentPublicKeyFingerprint}</strong></span>
          </div>
        </div>
      </div>

      {/* Active ML-KEM-768 Transatlantic & GCF/SCF Tunnel Lifespan & Emergency Re-Keying Dashboard */}
      <PqcTunnelLifespanDashboard />

      {/* Nozomi Networks Guardian Real-Time Industrial SCADA Protocol Anomaly Telemetry Feed */}
      <NozomiGuardianTelemetryPanel
        onEnforceDiodeBlock={(anomaly: NozomiScadaAnomaly) => {
          onBlockScadaSourceIp?.({
            ip: anomaly.srcIp,
            protocol: anomaly.protocol,
            functionCode: anomaly.functionCode,
            severity: anomaly.severity,
            reason: `Nozomi Guardian (${anomaly.id}): ${anomaly.protocol} ${anomaly.functionCode} targeting ${anomaly.dstAsset}`,
          });

          const blockedRecord: PqcTransferRecord = {
            id: `PQC-NZM-${anomaly.id.replace(/[^0-9]/g, '')}`,
            timestamp: new Date().toTimeString().split(' ')[0],
            direction: 'IT_TO_OT',
            fileName: `${anomaly.protocol.toLowerCase().replace(/[^a-z0-9]/g, '_')}_${anomaly.srcIp}.pcap`,
            fileSize: '64 KB',
            payloadType: 'SCADA_RECIPE',
            fileHash: `sha256:nozomi-${anomaly.id.toLowerCase()}-sealed`,
            pqcKemAlgorithm: 'ML-KEM-768 (Kyber-768 / FIPS 203)',
            pqcCiphertextToken: '0xnozomi74df3011...diode01',
            pqcSignatureAlgorithm: 'ML-DSA-65 (Dilithium-3 / FIPS 204)',
            pqcSignatureToken: '0x43b2f09a12c8...nzm891',
            clamAvScanResult: `Nozomi Guardian Alert: ${anomaly.protocol} ${anomaly.functionCode} (${anomaly.mitreIcsId})`,
            yaraMatchedRules: [`Nozomi_${anomaly.protocol.replace(/[^a-zA-Z0-9]/g, '_')}_${anomaly.mitreIcsId}`],
            cdrStatus: 'HALTED_ON_QUARANTINE',
            diodeStatus: 'DIODE_ISOLATED',
            status: 'QUARANTINED_BLOCKED',
            quarantineReason: anomaly.summary,
            threatDetails: anomaly.registerPayload,
            sourcePurdueLevel: anomaly.purdueTransition.split('->')[0]?.trim() || 'Level 3 (OT DMZ)',
            targetPurdueLevel: anomaly.purdueTransition.split('->')[1]?.trim() || 'Level 2 (PLC Cell)',
          };
          setTransfers((prev) => [blockedRecord, ...prev]);
        }}
      />

      {/* 4-Stage Air-Lock Quarantine Pipeline Flow Visualizer */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs font-mono">
          <span className="font-bold text-slate-200 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            <span>REAL-TIME AIR-LOCK TRANSIENT PIPELINE ARCHITECTURE</span>
          </span>
          <span className="text-slate-400">
            Current Route: <strong className="text-cyan-300">{direction === 'IT_TO_OT' ? 'Enterprise IT ➔ OT Cell' : 'OT Cell ➔ Enterprise IT'}</strong>
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {/* Stage 1: PQC Decapsulation */}
          <div className={`p-3.5 rounded-xl border transition-all space-y-1.5 ${
            activeStage === 1
              ? 'bg-cyan-950/80 border-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.4)] animate-pulse'
              : 'bg-slate-950 border-slate-800'
          }`}>
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400 font-semibold">STAGE 01</span>
              <Lock className="w-3.5 h-3.5 text-cyan-400" />
            </div>
            <div className="text-xs font-bold text-slate-100">PQC Ingress & Decap</div>
            <div className="text-[11px] text-slate-400 font-mono">
              ML-KEM-768 (Kyber) Decapsulation & Dilithium-3 signature check
            </div>
          </div>

          {/* Stage 2: ClamAV Antivirus Sandbox */}
          <div className={`p-3.5 rounded-xl border transition-all space-y-1.5 ${
            activeStage === 2
              ? 'bg-amber-950/80 border-amber-400 shadow-[0_0_15px_rgba(245,158,11,0.4)] animate-pulse'
              : 'bg-slate-950 border-slate-800'
          }`}>
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400 font-semibold">STAGE 02</span>
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
            </div>
            <div className="text-xs font-bold text-slate-100">ClamAV Heuristic Scan</div>
            <div className="text-[11px] text-slate-400 font-mono">
              8.6M virus signatures, byte-level ELF/PE unpacker & wiper checks
            </div>
          </div>

          {/* Stage 3: YARA OT/ICS Rule Inspection */}
          <div className={`p-3.5 rounded-xl border transition-all space-y-1.5 ${
            activeStage === 3
              ? 'bg-purple-950/80 border-purple-400 shadow-[0_0_15px_rgba(168,85,247,0.4)] animate-pulse'
              : 'bg-slate-950 border-slate-800'
          }`}>
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400 font-semibold">STAGE 03</span>
              <Flame className="w-3.5 h-3.5 text-purple-400" />
            </div>
            <div className="text-xs font-bold text-slate-100">YARA OT/ICS Engine</div>
            <div className="text-[11px] text-slate-400 font-mono">
              Modbus FC05 coil overrides, S7 memory patches, DNP3 unauthorized codes
            </div>
          </div>

          {/* Stage 4: Content Disarm & Reconstruction (CDR) */}
          <div className={`p-3.5 rounded-xl border transition-all space-y-1.5 ${
            activeStage === 4
              ? 'bg-blue-950/80 border-blue-400 shadow-[0_0_15px_rgba(59,130,246,0.4)] animate-pulse'
              : 'bg-slate-950 border-slate-800'
          }`}>
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400 font-semibold">STAGE 04</span>
              <FileCheck className="w-3.5 h-3.5 text-blue-400" />
            </div>
            <div className="text-xs font-bold text-slate-100">CDR Sanitization</div>
            <div className="text-[11px] text-slate-400 font-mono">
              Active macros stripped, structural sanitization, payload zeroing
            </div>
          </div>

          {/* Stage 5: Optical Data Diode Forward */}
          <div className={`p-3.5 rounded-xl border transition-all space-y-1.5 ${
            activeStage === 5
              ? 'bg-emerald-950/80 border-emerald-400 shadow-[0_0_15px_rgba(16,185,129,0.4)] animate-pulse'
              : 'bg-slate-950 border-slate-800'
          }`}>
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400 font-semibold">STAGE 05</span>
              <Radio className="w-3.5 h-3.5 text-emerald-400" />
            </div>
            <div className="text-xs font-bold text-slate-100">Optical Diode Transit</div>
            <div className="text-[11px] text-slate-400 font-mono">
              Hardware unidirectional optical forward into isolated target Purdue zone
            </div>
          </div>
        </div>
      </div>

      {/* Main Gateway Controls: Upload Simulator & Preset Payloads */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Preset Test Vectors & Custom File Transfer (5 Columns) */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
          <div>
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <UploadCloud className="w-4 h-4 text-cyan-400" />
              <span>Simulate Engineering Payload Dispatch</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Select pre-configured industrial payloads or dispatch custom test vectors across the PQC gateway air-lock.
            </p>
          </div>

          {/* Preset Buttons */}
          <div className="space-y-2.5">
            <div className="text-[11px] font-mono font-semibold text-slate-400 uppercase">
              1. Verified Clean Engineering Payloads (Allowed)
            </div>

            <button
              type="button"
              disabled={isProcessing}
              onClick={() => handleSimulateTransfer(
                'siemens_s7_1500_firmware_v3.2.bin',
                '4.8 MB',
                'PLC_FIRMWARE',
                false
              )}
              className="w-full p-2.5 rounded-lg text-left bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-slate-700 transition-colors flex items-center justify-between text-xs font-mono disabled:opacity-50"
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <div>
                  <div className="font-bold text-slate-200">Siemens S7-1500 Firmware Patch</div>
                  <div className="text-[10px] text-slate-400">siemens_s7_1500_firmware_v3.2.bin · 4.8 MB</div>
                </div>
              </div>
              <span className="text-[10px] text-emerald-300 font-bold px-2 py-0.5 rounded bg-emerald-950 border border-emerald-800">
                CLEAN
              </span>
            </button>

            <button
              type="button"
              disabled={isProcessing}
              onClick={() => handleSimulateTransfer(
                'turbines_historian_telemetry_q4.csv',
                '18.4 MB',
                'HISTORIAN_LOGS',
                false
              )}
              className="w-full p-2.5 rounded-lg text-left bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-slate-700 transition-colors flex items-center justify-between text-xs font-mono disabled:opacity-50"
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <div>
                  <div className="font-bold text-slate-200">Industrial Historian Telemetry Dump</div>
                  <div className="text-[10px] text-slate-400">turbines_historian_telemetry_q4.csv · 18.4 MB</div>
                </div>
              </div>
              <span className="text-[10px] text-emerald-300 font-bold px-2 py-0.5 rounded bg-emerald-950 border border-emerald-800">
                CLEAN
              </span>
            </button>
          </div>

          <div className="space-y-2.5 pt-2 border-t border-slate-800">
            <div className="text-[11px] font-mono font-semibold text-red-400 uppercase flex items-center gap-1.5">
              <Skull className="w-3.5 h-3.5 text-red-400" />
              <span>2. Malicious Weaponized Attack Test Vectors (Quarantined)</span>
            </div>

            <button
              type="button"
              disabled={isProcessing}
              onClick={() => handleSimulateTransfer(
                'scada_recipe_reactor_batch_malformed.json',
                '340 KB',
                'SCADA_RECIPE',
                true
              )}
              className="w-full p-2.5 rounded-lg text-left bg-red-950/30 hover:bg-red-950/50 border border-red-800/80 hover:border-red-700 transition-colors flex items-center justify-between text-xs font-mono disabled:opacity-50"
            >
              <div className="flex items-center gap-2">
                <Flame className="w-4 h-4 text-amber-400 shrink-0" />
                <div>
                  <div className="font-bold text-red-200">Modbus Single Coil Force Attack Recipe</div>
                  <div className="text-[10px] text-red-400">YARA match: ICS_Modbus_Coil_Override_FC05</div>
                </div>
              </div>
              <span className="text-[10px] text-red-300 font-bold px-2 py-0.5 rounded bg-red-950 border border-red-800">
                QUARANTINE
              </span>
            </button>

            <button
              type="button"
              disabled={isProcessing}
              onClick={() => handleSimulateTransfer(
                'siemens_tia_hotfix_infected.exe',
                '12.2 MB',
                'ENGINEERING_TOOL',
                true
              )}
              className="w-full p-2.5 rounded-lg text-left bg-red-950/30 hover:bg-red-950/50 border border-red-800/80 hover:border-red-700 transition-colors flex items-center justify-between text-xs font-mono disabled:opacity-50"
            >
              <div className="flex items-center gap-2">
                <Skull className="w-4 h-4 text-red-400 shrink-0" />
                <div>
                  <div className="font-bold text-red-200">Substation Wiper (Industroyer2)</div>
                  <div className="text-[10px] text-red-400">ClamAV hit: Win.Trojan.Industroyer2-9941.Gen</div>
                </div>
              </div>
              <span className="text-[10px] text-red-300 font-bold px-2 py-0.5 rounded bg-red-950 border border-red-800">
                QUARANTINE
              </span>
            </button>
          </div>

          {/* Custom File Dispatch Form */}
          <div className="pt-3 border-t border-slate-800 space-y-3 font-mono text-xs">
            <span className="text-[11px] font-semibold text-slate-300 uppercase block">
              3. Custom Engineering File Dispatch
            </span>
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="e.g. plc_routine_pump4_v2.bin"
                value={customFileName}
                onChange={(e) => setCustomFileName(e.target.value)}
                className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
              <button
                type="button"
                disabled={isProcessing || !customFileName.trim()}
                onClick={() => {
                  handleSimulateTransfer(
                    customFileName,
                    '2.4 MB',
                    'PLC_FIRMWARE',
                    isAttackSimulated
                  );
                  setCustomFileName('');
                }}
                className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold disabled:opacity-50 transition-colors flex items-center gap-1.5"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>Send</span>
              </button>
            </div>
            <label className="flex items-center gap-2 text-[11px] text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={isAttackSimulated}
                onChange={(e) => setIsAttackSimulated(e.target.checked)}
                className="rounded border-slate-800 text-cyan-500 focus:ring-0"
              />
              <span>Inject simulated OT/ICS Trojan payload to test quarantine air-lock</span>
            </label>
          </div>
        </div>

        {/* Right Column: Live Audit Log & Quarantine Vault (7 Columns) */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            {/* View Tabs */}
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setActiveTab('console')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'console'
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>Transfer Stream ({transfers.length})</span>
                </button>

                <button
                  type="button"
                  onClick={() => setActiveTab('quarantine')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'quarantine'
                      ? 'bg-red-950 text-red-300 border border-red-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Skull className="w-3.5 h-3.5 text-red-400" />
                  <span>Quarantine Vault ({quarantinedCount})</span>
                </button>

                <button
                  type="button"
                  onClick={() => setActiveTab('pqc_manifest')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'pqc_manifest'
                      ? 'bg-purple-950 text-purple-300 border border-purple-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Key className="w-3.5 h-3.5 text-purple-400" />
                  <span>PQC Cryptographic Manifest</span>
                </button>
              </div>

              <div className="text-[11px] font-mono text-slate-400 hidden sm:block">
                Diode Rate: <strong className="text-emerald-400">1.2 Gbps Optical</strong>
              </div>
            </div>

            {/* TAB 1: Transfer Stream */}
            {activeTab === 'console' && (
              <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                {transfers.map(tx => (
                  <div
                    key={tx.id}
                    onClick={() => setSelectedTransfer(tx)}
                    className={`p-3 rounded-lg border cursor-pointer transition-all font-mono text-xs ${
                      selectedTransfer?.id === tx.id
                        ? 'bg-slate-850 border-cyan-500 shadow-sm'
                        : 'bg-slate-950 hover:bg-slate-900 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="text-slate-400">{tx.timestamp}</span>
                        <span className="font-bold text-slate-100 truncate max-w-[220px]">{tx.fileName}</span>
                        <span className="text-[10px] text-slate-500">({tx.fileSize})</span>
                      </div>

                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                        tx.status === 'CLEAN_APPROVED'
                          ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                          : tx.status === 'MANUALLY_RELEASED_OVERRIDE'
                          ? 'bg-amber-950 text-amber-300 border-amber-800'
                          : 'bg-red-950 text-red-300 border-red-800'
                      }`}>
                        {tx.status}
                      </span>
                    </div>

                    <div className="flex items-center justify-between text-[11px] text-slate-400 mt-1.5 pt-1 border-t border-slate-900">
                      <span>{tx.sourcePurdueLevel} ➔ {tx.targetPurdueLevel}</span>
                      <span className="text-cyan-400">{tx.pqcKemAlgorithm.split(' ')[0]}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* TAB 2: Quarantine Vault */}
            {activeTab === 'quarantine' && (
              <div className="space-y-3 font-mono">
                {quarantinedCount === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500 bg-slate-950 rounded-lg border border-slate-800">
                    Quarantine air-lock is clear. Zero active malicious payloads currently isolated.
                  </div>
                ) : (
                  transfers.filter(t => t.status === 'QUARANTINED_BLOCKED').map(tx => (
                    <div key={tx.id} className="p-3.5 rounded-lg bg-red-950/20 border border-red-800/80 space-y-2">
                      <div className="flex items-start justify-between">
                        <div>
                          <div className="text-xs font-bold text-red-300 flex items-center gap-2">
                            <Skull className="w-3.5 h-3.5 text-red-400" />
                            <span>{tx.fileName}</span>
                            <span className="text-[10px] text-red-400 font-normal">({tx.id})</span>
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            Quarantined at: {tx.timestamp} · Target: {tx.targetPurdueLevel}
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={() => {
                            setSelectedTransfer(tx);
                            setIsReleaseModalOpen(true);
                          }}
                          className="px-2.5 py-1 text-[11px] font-bold rounded bg-amber-950 hover:bg-amber-900 text-amber-300 border border-amber-800 transition-colors"
                        >
                          Operator Release Override
                        </button>
                      </div>

                      <div className="p-2.5 rounded bg-slate-950 border border-red-900/60 text-[11px] space-y-1">
                        <div className="text-red-400 font-semibold">{tx.clamAvScanResult}</div>
                        {tx.yaraMatchedRules.length > 0 && (
                          <div className="text-amber-300">
                            Matched YARA Signatures: {tx.yaraMatchedRules.join(', ')}
                          </div>
                        )}
                        {tx.threatDetails && (
                          <div className="text-slate-300 text-[10.5px]">
                            {tx.threatDetails}
                          </div>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {/* TAB 3: PQC Cryptographic Manifest */}
            {activeTab === 'pqc_manifest' && selectedTransfer && (
              <div className="space-y-3 font-mono text-xs">
                <div className="p-3.5 rounded-lg bg-slate-950 border border-purple-900/70 space-y-2.5">
                  <div className="flex items-center justify-between text-purple-300 font-bold border-b border-slate-800 pb-2">
                    <span className="flex items-center gap-1.5">
                      <Key className="w-3.5 h-3.5 text-purple-400" />
                      <span>CRYPTOGRAPHIC PQC ENVELOPE MANIFEST</span>
                    </span>
                    <span className="text-[11px] text-slate-400">{selectedTransfer.id}</span>
                  </div>

                  <div className="space-y-1.5 text-[11px]">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Payload SHA-256:</span>
                      <span className="text-slate-300 truncate max-w-[280px]">{selectedTransfer.fileHash}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">PQC KEM Suite:</span>
                      <span className="text-cyan-300 font-bold">{selectedTransfer.pqcKemAlgorithm}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Kyber-768 Ciphertext:</span>
                      <span className="text-slate-300 font-mono">{selectedTransfer.pqcCiphertextToken}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Digital Signature:</span>
                      <span className="text-purple-300 font-bold">{selectedTransfer.pqcSignatureAlgorithm}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Dilithium Signature Token:</span>
                      <span className="text-slate-300 font-mono">{selectedTransfer.pqcSignatureToken}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Hardware Diode Transit:</span>
                      <span className={selectedTransfer.diodeStatus === 'OPTICAL_LINK_TRANSMITTED' ? 'text-emerald-400 font-bold' : 'text-red-400 font-bold'}>
                        {selectedTransfer.diodeStatus}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-400 leading-relaxed">
                  Cryptographically binds the transferred engineering artifact to hardware-attested root of trust. Quantum computers running Shor’s algorithm cannot derive the symmetric encryption key or forge vendor firmware signatures.
                </div>
              </div>
            )}
          </div>

          {/* Bottom Security Readiness Bar */}
          <div className="p-3 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <div className="flex items-center gap-2 text-emerald-400">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>AIR-LOCK READY: Optical Data Diode & ClamAV 1.4.1 Active</span>
            </div>
            <div>
              <span>Approved Transits: <strong className="text-slate-200">{approvedCount}</strong></span>
              <span className="mx-2">·</span>
              <span>Isolated Threats: <strong className="text-red-400">{quarantinedCount}</strong></span>
            </div>
          </div>
        </div>
      </div>

      {/* Operator Release Confirmation Modal */}
      {isReleaseModalOpen && selectedTransfer && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-amber-800 rounded-xl max-w-md w-full p-6 space-y-4 font-mono text-xs shadow-2xl">
            <div className="flex items-center gap-2 text-amber-400">
              <AlertTriangle className="w-5 h-5 text-amber-400" />
              <h3 className="text-base font-bold text-slate-100">
                Security Officer Quarantine Override
              </h3>
            </div>

            <p className="text-slate-300 leading-relaxed font-sans">
              You are manually releasing a quarantined payload ({selectedTransfer.fileName}) into an active industrial Purdue control zone. This will bypass the automated ClamAV and YARA stop-gates.
            </p>

            <div className="p-3 rounded bg-red-950/40 border border-red-800 text-red-300 space-y-1">
              <div className="font-bold">Active Threat Flags:</div>
              <div>{selectedTransfer.clamAvScanResult}</div>
            </div>

            <div className="space-y-2">
              <label className="block text-slate-400">
                Security Officer Passcode:
              </label>
              <input
                type="password"
                placeholder="Enter authorized officer PIN (e.g. 9942)"
                value={releasePasscode}
                onChange={(e) => setReleasePasscode(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-100 focus:outline-none focus:border-amber-500"
              />
            </div>

            <div className="space-y-2">
              <label className="block text-slate-400">
                Audit Override Authorization Note:
              </label>
              <textarea
                rows={2}
                placeholder="Document operational emergency rationale..."
                value={releaseNote}
                onChange={(e) => setReleaseNote(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg p-2 text-slate-100 focus:outline-none focus:border-amber-500 font-sans text-xs"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setIsReleaseModalOpen(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!releasePasscode.trim()}
                onClick={handleReleaseQuarantine}
                className="px-4 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold disabled:opacity-50 transition-colors"
              >
                Authorize & Disarm Diode
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
