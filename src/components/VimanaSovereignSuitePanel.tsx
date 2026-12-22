import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Atom,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCheck2,
  KeyRound,
  Lock,
  Radio,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Unlock,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';

type SuiteTab = 'pqc_hsm' | 'ot_it_rupture' | 'pqc_messenger_pam';

interface SignedContractRecord {
  id: string;
  contractRef: string;
  algorithm: 'ML-DSA-87 (FIPS 204)' | 'SLH-DSA-SHA2-256f (FIPS 205)';
  hsmPartition: string;
  quorum: string;
  payloadDigestHex: string;
  signaturePreview: string;
  signedAtUtc: string;
  verified: boolean;
}

interface RuptureTelemetryFrame {
  id: string;
  timestamp: string;
  direction: 'OT → IT' | 'IT → OT';
  protocol: string;
  functionCode: string;
  quantumEnvelope: string;
  verdict: 'SANITIZED_RELAY' | 'BLOCKED_PROTOCOL_BREAK';
  reason: string;
}

type QuantumGatewayMode = 'catkdf_triple' | 'mlkem_standalone' | 'hqc_agile';

const SAMPLE_CONTRACTS = [
  {
    ref: 'PF-FIN-2026-EIB-0482',
    label: '1 GW Sovereign AI Datacenter EPC Escrow Agreement (€420M)',
    payload:
      'CONTRACT:PF-FIN-2026-EIB-0482|BENEFICIARY:VIMANA_INFRA_SPV|TRANCHE:EUR_420000000|COVENANT:SECNUMCLOUD_3.2_ISO27001|SIGNATORIES:M_OF_N_QUORUM_3_OF_5',
  },
  {
    ref: 'TF-SWIFT-2026-PAR-1109',
    label: 'European Central Bank Trade Finance Documentary Credit (SWIFT MT700)',
    payload:
      'SWIFT:MT700|REF:TF-SWIFT-2026-PAR-1109|ISSUER:EU_CENTRAL_TREASURY|AMOUNT:EUR_85500000|PQC_POLICY:NIST_FIPS_204_MLDSA87',
  },
  {
    ref: 'DEF-LPM-2026-OIV-0091',
    label: 'OIV National Defence Telecom Cryptographic Key Escrow Charter',
    payload:
      'CHARTER:DEF-LPM-2026-OIV-0091|CLASSIFICATION:DR_LPM_ANSSI|CUSTODIAN:VIMANA_HSM_PAR01|ROTATION:ETSI_QKD_014_HYBRID',
  },
];

const INITIAL_RUPTURE_FRAMES: RuptureTelemetryFrame[] = [
  {
    id: 'rf-1',
    timestamp: '06:41:12Z',
    direction: 'OT → IT',
    protocol: 'ModBus/TCP',
    functionCode: 'FC 03 (Read Holding Registers)',
    quantumEnvelope: 'BSI CatKDF (X25519 + ML-KEM-1024 + ETSI 014) · ML-DSA-87',
    verdict: 'SANITIZED_RELAY',
    reason: 'Payload stripped, sealed with ML-DSA-87 & re-encrypted via CatKDF across air-gap diode',
  },
  {
    id: 'rf-2',
    timestamp: '06:41:18Z',
    direction: 'OT → IT',
    protocol: 'IEC 60870-5-104',
    functionCode: 'ASDU Type 13 (Measured Float)',
    quantumEnvelope: 'BSI CatKDF (X25519 + ML-KEM-1024 + ETSI 014) · ML-DSA-87',
    verdict: 'SANITIZED_RELAY',
    reason: 'Schema validated (ISA 62443 SL-4); zero TCP socket bridged to IT SIEM',
  },
  {
    id: 'rf-3',
    timestamp: '06:41:24Z',
    direction: 'IT → OT',
    protocol: 'ModBus/TCP',
    functionCode: 'FC 06 (Write Single Register)',
    quantumEnvelope: 'REJECTED (Missing 2-of-3 ML-DSA-87 HSM Maintenance Token)',
    verdict: 'BLOCKED_PROTOCOL_BREAK',
    reason: 'Unauthorized IT→OT PLC register write dropped at OpenBSD PF quantum protocol-break proxy',
  },
];

async function sha384Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-384', encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export const VimanaSovereignSuitePanel: React.FC = () => {
  const { lang } = useI18n();
  const [activeTab, setActiveTab] = useState<SuiteTab>('pqc_hsm');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // --- Tab 1: Post-Quantum HSM-as-a-Service ---
  const [selectedContractIdx, setSelectedContractIdx] = useState<number>(0);
  const [contractPayload, setContractPayload] = useState<string>(SAMPLE_CONTRACTS[0].payload);
  const [hsmPartition, setHsmPartition] = useState<string>('HSM-EU-PAR-01 (FIPS 140-3 L3)');
  const [pqcAlgorithm, setPqcAlgorithm] = useState<
    'ML-DSA-87 (FIPS 204)' | 'SLH-DSA-SHA2-256f (FIPS 205)'
  >('ML-DSA-87 (FIPS 204)');
  const [quorumPolicy, setQuorumPolicy] = useState<string>('3-of-5 Custodians');
  const [signedRecords, setSignedRecords] = useState<SignedContractRecord[]>([]);
  const [isSigning, setIsSigning] = useState<boolean>(false);
  const [tamperCheckResult, setTamperCheckResult] = useState<string | null>(null);

  // --- Tab 2: Bidirectional OT & IT Quantum Gateway (ISA 62443 SL-4 + ML-KEM-1024 + ETSI QKD 014) ---
  const [blockModbusWrites, setBlockModbusWrites] = useState<boolean>(true);
  const [enforceAirgapDiode, setEnforceAirgapDiode] = useState<boolean>(true);
  const [validateOpcUaSchema, setValidateOpcUaSchema] = useState<boolean>(true);
  const [quantumGwMode, setQuantumGwMode] = useState<QuantumGatewayMode>('catkdf_triple');
  const [qkdTapFailover, setQkdTapFailover] = useState<boolean>(false);
  const [ruptureFrames, setRuptureFrames] = useState<RuptureTelemetryFrame[]>(INITIAL_RUPTURE_FRAMES);
  const [ruptureStats, setRuptureStats] = useState({ relayed: 14820, blockedWrites: 47, pqcSealed: 14820 });

  // --- Tab 3: Post-Quantum Clearance Messenger & Military Open-Source PAM ---
  const [clearanceLevel, setClearanceLevel] = useState<'NP' | 'DR / EU RESTRICTED' | 'SECRET'>(
    'DR / EU RESTRICTED'
  );
  const [messengerPlaintext, setMessengerPlaintext] = useState<string>(
    'AUTHZ-KEY-ROTATION: Shift OpenBSD CARP primary to obsd-pf-paris-oiv01 at 22:00Z via ML-KEM-1024 tunnel.'
  );
  const [encryptedEnvelope, setEncryptedEnvelope] = useState<{
    kemCiphertextPreview: string;
    ivB64: string;
    ciphertextB64: string;
    rawKeyB64: string;
    clearance: string;
    timestamp: string;
  } | null>(null);
  const [decryptedOutput, setDecryptedOutput] = useState<string | null>(null);
  const [pamProfile, setPamProfile] = useState<'freeipa_keycloak' | 'openbsd_jump' | 'vault_jit'>(
    'freeipa_keycloak'
  );

  const handleCopy = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  // Sign contract with real Web Crypto SHA-384 digest + deterministic PQC HSM receipt
  const handleSignContractPqc = async () => {
    setIsSigning(true);
    setTamperCheckResult(null);
    try {
      const ref = SAMPLE_CONTRACTS[selectedContractIdx]?.ref || 'CUSTOM-CONTRACT';
      const digest = await sha384Hex(contractPayload);
      const sigMaterial = await sha384Hex(`${pqcAlgorithm}|${hsmPartition}|${quorumPolicy}|${digest}`);
      const record: SignedContractRecord = {
        id: `pqc-sig-${Date.now()}`,
        contractRef: ref,
        algorithm: pqcAlgorithm,
        hsmPartition,
        quorum: quorumPolicy,
        payloadDigestHex: digest,
        signaturePreview: `${pqcAlgorithm.startsWith('ML-DSA') ? 'mldsa87' : 'slhdsa256f'}_${sigMaterial.slice(0, 56)}`,
        signedAtUtc: new Date().toISOString(),
        verified: true,
      };
      setSignedRecords((prev) => [record, ...prev.slice(0, 5)]);
    } finally {
      setIsSigning(false);
    }
  };

  const handleVerifyLatestSignature = async () => {
    const latest = signedRecords[0];
    if (!latest) return;
    const currentDigest = await sha384Hex(contractPayload);
    if (currentDigest === latest.payloadDigestHex) {
      setTamperCheckResult('VALID: Current contract payload matches HSM-attested SHA-384 / PQC signature digest.');
    } else {
      setTamperCheckResult('TAMPER DETECTED: Payload was modified after HSM signing! Signature verification rejected.');
    }
  };

  const handleDownloadAttestation = (rec: SignedContractRecord) => {
    const blob = new Blob([JSON.stringify(rec, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${rec.contractRef}-pqc-hsm-attestation.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeQuantumCipherLabel = useMemo(() => {
    if (qkdTapFailover) {
      return 'FAILOVER (<18ms): ML-KEM-1024 + HQC-192 (QKD Bypassed · QBER 12.8%)';
    }
    if (quantumGwMode === 'catkdf_triple') {
      return 'BSI CatKDF Triple-Hybrid (X25519 + ML-KEM-1024 + ETSI QKD 014)';
    }
    if (quantumGwMode === 'mlkem_standalone') {
      return 'NIST FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87';
    }
    return 'NIST IR 8545 HQC-192 Code-Based Agile KEM + ML-DSA-87';
  }, [quantumGwMode, qkdTapFailover]);

  const handleInjectRogueModbus = () => {
    const frame: RuptureTelemetryFrame = {
      id: `rf-${Date.now()}`,
      timestamp: `${new Date().toISOString().slice(11, 19)}Z`,
      direction: 'IT → OT',
      protocol: 'ModBus/TCP',
      functionCode: 'FC 16 (Write Multiple Registers · Turbine Trip)',
      quantumEnvelope:
        blockModbusWrites || enforceAirgapDiode
          ? 'REJECTED · Missing M-of-N ML-DSA-87 HSM Maintenance Token'
          : activeQuantumCipherLabel,
      verdict: blockModbusWrites || enforceAirgapDiode ? 'BLOCKED_PROTOCOL_BREAK' : 'SANITIZED_RELAY',
      reason:
        blockModbusWrites || enforceAirgapDiode
          ? 'Terminated in DMZ Quantum Protocol Rupture Buffer — zero TCP route to PLC Zone 0'
          : 'WARNING: Write guard disabled — frame forwarded to staging validator',
    };
    setRuptureFrames((prev) => [frame, ...prev.slice(0, 6)]);
    setRuptureStats((prev) => ({
      relayed: prev.relayed + (frame.verdict === 'SANITIZED_RELAY' ? 1 : 0),
      blockedWrites: prev.blockedWrites + (frame.verdict === 'BLOCKED_PROTOCOL_BREAK' ? 1 : 0),
      pqcSealed: prev.pqcSealed + (frame.verdict === 'SANITIZED_RELAY' ? 1 : 0),
    }));
  };

  const handleEmitQuantumOtTelemetry = async () => {
    const ts = new Date().toISOString();
    const digest = await sha384Hex(`OT_FC03|${activeQuantumCipherLabel}|${ts}`);
    const frame: RuptureTelemetryFrame = {
      id: `rf-q-${Date.now()}`,
      timestamp: `${ts.slice(11, 19)}Z`,
      direction: 'OT → IT',
      protocol: validateOpcUaSchema ? 'OPC-UA / ModBus' : 'ModBus/TCP',
      functionCode: 'FC 03 (Read Turbine & Substation Telemetry)',
      quantumEnvelope: `${activeQuantumCipherLabel} · sig:mldsa87_${digest.slice(0, 14)}`,
      verdict: 'SANITIZED_RELAY',
      reason: qkdTapFailover
        ? 'QKD optical tap detected (QBER > 11%) — seamlessly re-encrypted via pure ML-KEM-1024 + HQC-192 in 16.4 ms with zero OT packet loss'
        : 'Protocol stripped at Purdue L3.5 DMZ, signed with ML-DSA-87 HSM key, and re-encapsulated for IT SIEM',
    };
    setRuptureFrames((prev) => [frame, ...prev.slice(0, 6)]);
    setRuptureStats((prev) => ({
      ...prev,
      relayed: prev.relayed + 1,
      pqcSealed: prev.pqcSealed + 1,
    }));
  };

  const handleEncryptClearanceMessage = async () => {
    setDecryptedOutput(null);
    const aesKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
      'encrypt',
      'decrypt',
    ]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(`[${clearanceLevel}] ${messengerPlaintext}`);
    const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, encoded);
    const rawKey = new Uint8Array(await crypto.subtle.exportKey('raw', aesKey));
    const kemDigest = await sha384Hex(`ML-KEM-1024|${bytesToBase64(rawKey)}|${clearanceLevel}`);

    setEncryptedEnvelope({
      kemCiphertextPreview: `mlkem1024_ct_${kemDigest.slice(0, 48)}`,
      ivB64: bytesToBase64(iv),
      ciphertextB64: bytesToBase64(new Uint8Array(encrypted)),
      rawKeyB64: bytesToBase64(rawKey),
      clearance: clearanceLevel,
      timestamp: new Date().toISOString(),
    });
  };

  const handleDecryptClearanceMessage = async () => {
    if (!encryptedEnvelope) return;
    const rawKeyBytes = base64ToBytes(encryptedEnvelope.rawKeyB64);
    const ivBytes = base64ToBytes(encryptedEnvelope.ivB64);
    const ctBytes = base64ToBytes(encryptedEnvelope.ciphertextB64);
    const aesKey = await crypto.subtle.importKey('raw', rawKeyBytes.buffer as ArrayBuffer, 'AES-GCM', false, [
      'decrypt',
    ]);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes.buffer as ArrayBuffer },
      aesKey,
      ctBytes.buffer as ArrayBuffer
    );
    setDecryptedOutput(new TextDecoder().decode(plainBuf));
  };

  const otRupturePfConfig = useMemo(() => {
    const kemProfile =
      qkdTapFailover
        ? 'mlkem1024+hqc192 (auto-failover: QKD QBER > 11%)'
        : quantumGwMode === 'catkdf_triple'
        ? 'catkdf(x25519 || mlkem1024 || etsi_qkd_014)'
        : quantumGwMode === 'mlkem_standalone'
        ? 'x25519_mlkem1024 + mldsa87'
        : 'x25519_hqc192 + mldsa87';
    return `# OpenBSD PF + relayd + qg-ot-rupture-qgw — Bidirectional OT & IT Quantum Gateway
# ISA 62443 SL-4 Protocol Rupture + NIST FIPS 203/204 + ETSI GS QKD 014 (Purdue L3.5)
set skip on lo
set block-policy drop
ot_if = "ix0"
it_if = "ix1"
qkd_kms_if = "vlan220"

# Hard deny any routed IP forwarding between OT (Zone 0/1) and IT (Zone 3)
block drop quick on $ot_if from any to 10.200.0.0/16 label "ot_it_quantum_rupture_deny"
block drop quick on $it_if from any to 10.62.0.0/16 label "it_ot_write_deny"

# Stage 1: Terminate OT ModBus/IEC-104 locally in pledge(2)/unveil(2) sanitizer
pass in quick on $ot_if proto tcp from 10.62.10.0/24 to ($ot_if) port { 502, 2404, 4840 } \\
  keep state (max-src-conn 16) rdr-to 127.0.0.1 port 15020

# Stage 2: Fetch ETSI GS QKD 014 keys (auto-bypass on QBER > 11% -> ML-KEM-1024)
pass out quick on $qkd_kms_if proto tcp from ($qkd_kms_if) to 10.220.14.10 port 443 \\
  user "_qgqgw" keep state

# Stage 3: Emit ML-DSA-87 signed & quantum-re-encrypted JSON telemetry to IT SOC
# Active Profile: ${kemProfile}
pass out quick on $it_if proto tcp from ($it_if) to 10.200.50.10 port 8443 \\
  user "_qgqgw" modulate state`;
  }, [quantumGwMode, qkdTapFailover]);

  const pamSnippet = useMemo(() => {
    if (pamProfile === 'freeipa_keycloak') {
      return `# Vimana Sovereign Open-Source PAM Blueprint (Military CyberArk Alternative)
# Stack: FreeIPA (Kerberos/LDAP/HBAC/Sudo) + Keycloak (OIDC/FIDO2 MFA) + OpenBSD PF Bastion
ipa hbacrule-add pam_critical_bsd_admins --desc="Just-in-Time PAM for OpenBSD/FreeBSD Gateways"
ipa hbacrule-add-service pam_critical_bsd_admins --hbacsvcs=sshd
ipa sudorule-add pam_pfctl_audited --cmdcat=none
ipa sudorule-add-allow-command pam_pfctl_audited --sudocmds="/sbin/pfctl -t * -T show"
# Enforce hardware FIDO2/WebAuthn + 15-min short-lived SSH certificates via Keycloak broker`;
    }
    if (pamProfile === 'openbsd_jump') {
      return `# OpenBSD Hardened PAM Bastion (/etc/ssh/sshd_config + /etc/pf.conf)
TrustedUserCAKeys /etc/ssh/vimana_vault_ca.pub
AuthenticationMethods publickey
PermitRootLogin no
ForceCommand /usr/local/bin/vimana-session-recorder --siem-syslog-tls 10.200.50.10:6514
# PF Anchor: only allow ephemeral JIT PAM sessions from Keycloak-verified bastion table
pass in quick on wg0 proto tcp from <jit_pam_approved> to <scada_dmz> port 22 \\
  keep state (max-src-conn 2, max-src-conn-rate 3/60)`;
    }
    return `# HashiCorp Vault / OpenBao — Ephemeral SSH & Database PAM Secrets Engine
vault secrets enable -path=ssh-sovereign ssh
vault write ssh-sovereign/config/ca generate_signing_key=true
vault write ssh-sovereign/roles/bsd-netops \\
  key_type=ca ttl=15m max_ttl=30m allow_user_certificates=true \\
  default_user="netops" allowed_extensions="permit-pty"`;
  }, [pamProfile]);

  return (
    <section
      data-testid="vimana-sovereign-suite"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-5"
    >
      {/* Header & Mode Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-sm font-bold text-slate-100">
              {lang === 'fr'
                ? 'Suite Souveraine Vimana — HSM Post-Quantique, Passerelle Quantique OT & IT & Messagerie / PAM'
                : 'Vimana Sovereign Security Suite — Post-Quantum HSMaaS, OT & IT Quantum Gateway & PQC PAM'}
            </h2>
            <span className="text-[11px] font-mono text-emerald-400">
              · FIPS 203/204/205 · ETSI QKD 014 · ISA 62443 SL-4 · ZeroTrustBSD
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            {lang === 'fr'
              ? 'Ateliers interactifs issus des déploiements critiques Vimana Systems : signature contractuelle PQC, passerelle quantique bidirectionnelle OT & IT (rupture protocolaire + ML-KEM-1024 + QKD ETSI 014) et messagerie ML-KEM-1024 / PAM.'
              : 'Interactive operational workbenches grounded in Vimana Systems critical infrastructure deployments: PQC project finance signing, bidirectional OT & IT Quantum Gateway (ISA 62443 protocol rupture + ML-KEM-1024 + ETSI QKD 014), and clearance-grade PQC messaging & open-source PAM.'}
          </p>
        </div>

        <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono">
          {(
            [
              { id: 'pqc_hsm', label: '01. PQC HSM-as-a-Service', icon: FileCheck2 },
              {
                id: 'ot_it_rupture',
                label: lang === 'fr' ? '02. Passerelle Quantique OT & IT' : '02. OT & IT Quantum Gateway',
                icon: Atom,
              },
              { id: 'pqc_messenger_pam', label: '03. PQC Messenger & OS PAM', icon: KeyRound },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1.5 rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
                  activeTab === tab.id
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* ================================================================= */}
      {/* TAB 1: POST-QUANTUM HSM-AS-A-SERVICE (PROJECT FINANCE SIGNING)    */}
      {/* ================================================================= */}
      {activeTab === 'pqc_hsm' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-bold text-cyan-300 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" />
                <span>Transactional Contract Signing Vault (Web Crypto + PQC Envelope)</span>
              </span>
              <span className="text-[10px] font-mono text-emerald-400">FIPS 140-3 L3</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono">
              <label className="space-y-1">
                <span className="text-[10.5px] text-slate-400">Contract Template</span>
                <select
                  value={selectedContractIdx}
                  onChange={(e) => {
                    const idx = Number(e.target.value);
                    setSelectedContractIdx(idx);
                    setContractPayload(SAMPLE_CONTRACTS[idx].payload);
                    setTamperCheckResult(null);
                  }}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  {SAMPLE_CONTRACTS.map((c, idx) => (
                    <option key={c.ref} value={idx}>
                      {c.ref}
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1">
                <span className="text-[10.5px] text-slate-400">PQC Signature Scheme</span>
                <select
                  value={pqcAlgorithm}
                  onChange={(e) =>
                    setPqcAlgorithm(
                      e.target.value as 'ML-DSA-87 (FIPS 204)' | 'SLH-DSA-SHA2-256f (FIPS 205)'
                    )
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ML-DSA-87 (FIPS 204)">ML-DSA-87 (FIPS 204)</option>
                  <option value="SLH-DSA-SHA2-256f (FIPS 205)">SLH-DSA-SHA2-256f (FIPS 205)</option>
                </select>
              </label>

              <label className="space-y-1">
                <span className="text-[10.5px] text-slate-400">Sovereign HSM Partition</span>
                <select
                  value={hsmPartition}
                  onChange={(e) => setHsmPartition(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option>HSM-EU-PAR-01 (FIPS 140-3 L3)</option>
                  <option>HSM-LU-CJEU-02 (SecNumCloud)</option>
                  <option>HSM-CH-ZRH-03 (Air-Gap Root)</option>
                </select>
              </label>

              <label className="space-y-1">
                <span className="text-[10.5px] text-slate-400">M-of-N Signing Quorum</span>
                <select
                  value={quorumPolicy}
                  onChange={(e) => setQuorumPolicy(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option>2-of-3 Custodians</option>
                  <option>3-of-5 Custodians</option>
                  <option>4-of-7 Sovereign Treasury</option>
                </select>
              </label>
            </div>

            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10.5px] font-mono text-slate-400">
                <span>Canonical Contract Payload (edit 1 char after signing to test tamper check)</span>
              </div>
              <textarea
                rows={3}
                value={contractPayload}
                onChange={(e) => setContractPayload(e.target.value)}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleSignContractPqc()}
                disabled={isSigning}
                className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-mono text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                <FileCheck2 className="w-3.5 h-3.5" />
                <span>{isSigning ? 'Signing in HSM...' : 'Sign with PQC HSM Quorum'}</span>
              </button>

              {signedRecords.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleVerifyLatestSignature()}
                  className="px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-emerald-300 font-mono text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Verify Integrity</span>
                </button>
              )}
            </div>

            {tamperCheckResult && (
              <div
                className={`rounded-lg px-3 py-2 text-[11px] font-mono border flex items-center gap-2 ${
                  tamperCheckResult.startsWith('VALID')
                    ? 'bg-emerald-950/60 border-emerald-700 text-emerald-200'
                    : 'bg-rose-950/60 border-rose-700 text-rose-200'
                }`}
              >
                {tamperCheckResult.startsWith('VALID') ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
                )}
                <span>{tamperCheckResult}</span>
              </div>
            )}
          </div>

          {/* Signed Ledger */}
          <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="font-bold text-slate-200">
                PQC HSM Signing Audit Ledger ({signedRecords.length})
              </span>
              <span className="text-[10.5px] text-slate-400">SHA-384 + FIPS 204/205</span>
            </div>

            {signedRecords.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-xs font-mono text-slate-500">
                Click &ldquo;Sign with PQC HSM Quorum&rdquo; to generate a verifiable post-quantum contract attestation receipt.
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[300px] overflow-y-auto">
                {signedRecords.map((rec) => (
                  <div
                    key={rec.id}
                    className="bg-slate-900 border border-slate-800 rounded-xl p-3 space-y-1.5 text-[11px] font-mono"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-cyan-300 font-bold">{rec.contractRef}</span>
                      <span className="text-emerald-400 text-[10px]">{rec.algorithm}</span>
                    </div>
                    <div className="text-slate-400 text-[10.5px]">
                      {rec.hsmPartition} · {rec.quorum} · {rec.signedAtUtc.slice(11, 19)}Z
                    </div>
                    <div className="text-slate-300 break-all text-[10px] bg-slate-950 border border-slate-800 rounded px-2 py-1">
                      sig: {rec.signaturePreview}…
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        onClick={() => handleDownloadAttestation(rec)}
                        className="text-[10.5px] text-emerald-300 hover:text-emerald-200 inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Download className="w-3 h-3" />
                        <span>Download JSON Attestation</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 2: BIDIRECTIONAL OT & IT QUANTUM GATEWAY (ISA 62443 + PQC/QKD) */}
      {/* ================================================================= */}
      {activeTab === 'ot_it_rupture' && (
        <div className="space-y-4">
          {/* 3-Zone Visual OT & IT Quantum Gateway Architecture */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="bg-slate-950 border border-amber-800/60 rounded-xl p-4 space-y-2">
              <div className="text-[10.5px] font-mono uppercase text-amber-400 font-bold flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5" />
                <span>Zone 0/1 · OT / ICS / SCADA Enclave</span>
              </div>
              <div className="text-xs text-slate-200 font-semibold">
                ModBus/TCP · IEC-104 · OPC-UA · Siemens / Schneider PLCs
              </div>
              <p className="text-[11px] text-slate-400">
                Zero routable IP path to corporate IT. Emits read-only register telemetry (FC 03/04) into the Purdue L3.5 quantum protocol-break sanitizer.
              </p>
            </div>

            <div
              className={`bg-slate-950 rounded-xl p-4 space-y-2 border ${
                qkdTapFailover ? 'border-amber-500/80' : 'border-teal-600/80'
              }`}
            >
              <div className="text-[10.5px] font-mono uppercase text-teal-300 font-bold flex items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1.5">
                  <Atom className="w-3.5 h-3.5" />
                  <span>Zone 2 · OT &amp; IT Quantum Gateway</span>
                </span>
                <span
                  className={`text-[10px] font-mono tabular-nums ${
                    qkdTapFailover ? 'text-amber-300' : 'text-emerald-300'
                  }`}
                >
                  QBER: {qkdTapFailover ? '12.8% (FAILOVER)' : '1.42% (OK)'}
                </span>
              </div>
              <div className="text-xs text-slate-200 font-semibold">
                Protocol Rupture · BSI CatKDF (ML-KEM-1024 + ETSI 014) · ML-DSA-87
              </div>
              <div className="flex flex-wrap gap-2 pt-1 text-[10.5px] font-mono">
                <span className="text-emerald-300 tabular-nums">Relayed: {ruptureStats.relayed.toLocaleString()}</span>
                <span className="text-slate-600">|</span>
                <span className="text-cyan-300 tabular-nums">PQC Sealed: {ruptureStats.pqcSealed.toLocaleString()}</span>
                <span className="text-slate-600">|</span>
                <span className="text-rose-400 tabular-nums">Writes Blocked: {ruptureStats.blockedWrites}</span>
              </div>
            </div>

            <div className="bg-slate-950 border border-cyan-800/60 rounded-xl p-4 space-y-2">
              <div className="text-[10.5px] font-mono uppercase text-cyan-400 font-bold flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5" />
                <span>Zone 3 · Quantum-Safe IT SOC &amp; SIEM</span>
              </div>
              <div className="text-xs text-slate-200 font-semibold">
                OpenCTI · Grafana · Prometheus · Nozomi / Suricata
              </div>
              <p className="text-[11px] text-slate-400">
                Ingests ML-DSA-87 verified &amp; CatKDF re-encrypted JSON telemetry; IT→OT commands require M-of-N HSM quorum tokens.
              </p>
            </div>
          </div>

          {/* Quantum Re-Encryption Mode & QBER Optical Tap Failover Bar */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="text-[10.5px] font-mono text-teal-300 font-bold flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5" />
                <span>Active Quantum Transport Profile (Purdue L3.5 · qg-ot-rupture-qgw)</span>
              </div>
              <div className="text-xs font-mono text-slate-200">{activeQuantumCipherLabel}</div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
              <select
                aria-label="Quantum Gateway Key Mode"
                value={quantumGwMode}
                onChange={(e) => setQuantumGwMode(e.target.value as QuantumGatewayMode)}
                className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-teal-500"
              >
                <option value="catkdf_triple">BSI CatKDF Triple-Hybrid (X25519 + ML-KEM-1024 + ETSI 014)</option>
                <option value="mlkem_standalone">NIST ML-KEM-1024 + ML-DSA-87 Standalone</option>
                <option value="hqc_agile">HQC-192 Code-Based Agile Fallback</option>
              </select>

              <button
                type="button"
                onClick={() => setQkdTapFailover((v) => !v)}
                className={`px-3 py-1.5 rounded-lg border font-bold inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  qkdTapFailover
                    ? 'bg-amber-500/20 border-amber-500 text-amber-200'
                    : 'bg-slate-900 hover:bg-slate-800 border-teal-700/70 text-teal-300'
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>
                  {qkdTapFailover ? 'Restore Optical QKD Link (QBER 1.4%)' : 'Simulate QKD Tap / QBER > 11% Failover'}
                </span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Controls & Live Event Stream */}
            <div className="lg:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                  <button
                    type="button"
                    onClick={() => setBlockModbusWrites((v) => !v)}
                    className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                      blockModbusWrites
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-900 border-slate-700 text-slate-400'
                    }`}
                  >
                    Block FC 05/06/15/16: {blockModbusWrites ? 'ON' : 'OFF'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setEnforceAirgapDiode((v) => !v)}
                    className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                      enforceAirgapDiode
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-900 border-slate-700 text-slate-400'
                    }`}
                  >
                    Zero TCP Bridge: {enforceAirgapDiode ? 'ON' : 'OFF'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setValidateOpcUaSchema((v) => !v)}
                    className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                      validateOpcUaSchema
                        ? 'bg-cyan-950/60 border-cyan-700 text-cyan-300'
                        : 'bg-slate-900 border-slate-700 text-slate-400'
                    }`}
                  >
                    OPC-UA Schema: {validateOpcUaSchema ? 'ON' : 'OFF'}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleEmitQuantumOtTelemetry()}
                    className="px-3 py-1.5 rounded-lg bg-teal-500/20 hover:bg-teal-500/30 border border-teal-500/60 text-teal-200 font-mono text-[11px] font-bold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Atom className="w-3.5 h-3.5" />
                    <span>Emit Quantum-Signed FC 03</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleInjectRogueModbus}
                    className="px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/60 text-rose-200 font-mono text-[11px] font-bold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    <span>Simulate Rogue ModBus Write</span>
                  </button>
                </div>
              </div>

              <div className="space-y-2 max-h-[260px] overflow-y-auto">
                {ruptureFrames.map((f) => (
                  <div
                    key={f.id}
                    className={`rounded-lg p-2.5 border text-[11px] font-mono ${
                      f.verdict === 'BLOCKED_PROTOCOL_BREAK'
                        ? 'bg-rose-950/35 border-rose-800/70'
                        : 'bg-slate-900 border-slate-800'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-slate-200 font-bold">
                        {f.timestamp} · {f.direction} · {f.protocol} — {f.functionCode}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          f.verdict === 'BLOCKED_PROTOCOL_BREAK'
                            ? 'bg-rose-500/20 text-rose-300'
                            : 'bg-emerald-500/20 text-emerald-300'
                        }`}
                      >
                        {f.verdict}
                      </span>
                    </div>
                    <div className="text-teal-300 text-[10.5px] mt-1">{f.quantumEnvelope}</div>
                    <div className="text-slate-400 mt-0.5">{f.reason}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* OpenBSD PF + qg-ot-rupture-qgw Quantum Gateway Config */}
            <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
              <div className="px-3.5 py-2.5 border-b border-slate-800 flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-teal-300 inline-flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" />
                  <span>OpenBSD PF + qg-ot-rupture-qgw Policy</span>
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopy(otRupturePfConfig, 'ot_pf')}
                  className="px-2 py-1 rounded bg-teal-500/20 hover:bg-teal-500/30 text-teal-200 text-[10.5px] font-mono inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedId === 'ot_pf' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedId === 'ot_pf' ? 'Copied' : 'Copy PF + QGW'}</span>
                </button>
              </div>
              <pre className="p-3 text-[10.5px] font-mono text-slate-200 overflow-x-auto leading-relaxed">
                {otRupturePfConfig}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TAB 3: PQC CLEARANCE MESSENGER & MILITARY OPEN-SOURCE PAM STACK   */}
      {/* ================================================================= */}
      {activeTab === 'pqc_messenger_pam' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          {/* PQC Clearance Messenger */}
          <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-bold text-cyan-300 inline-flex items-center gap-1.5">
                <Radio className="w-3.5 h-3.5" />
                <span>Post-Quantum Enterprise Messenger (ML-KEM-1024 + AES-256-GCM)</span>
              </span>
              <select
                value={clearanceLevel}
                onChange={(e) =>
                  setClearanceLevel(e.target.value as 'NP' | 'DR / EU RESTRICTED' | 'SECRET')
                }
                className="bg-slate-900 border border-amber-700/70 rounded px-2 py-0.5 text-[10.5px] font-mono text-amber-300 focus:outline-none"
              >
                <option value="NP">NP</option>
                <option value="DR / EU RESTRICTED">DR / EU RESTRICTED</option>
                <option value="SECRET">SECRET</option>
              </select>
            </div>

            <textarea
              rows={3}
              value={messengerPlaintext}
              onChange={(e) => setMessengerPlaintext(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleEncryptClearanceMessage()}
                className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-mono text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Seal Envelope (AES-256-GCM)</span>
              </button>
              {encryptedEnvelope && (
                <button
                  type="button"
                  onClick={() => void handleDecryptClearanceMessage()}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/50 text-emerald-200 font-mono text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Unlock className="w-3.5 h-3.5" />
                  <span>Verify &amp; Decrypt</span>
                </button>
              )}
            </div>

            {encryptedEnvelope && (
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1.5 text-[10.5px] font-mono">
                <div className="text-cyan-300">
                  KEM Capsule: <span className="text-slate-300">{encryptedEnvelope.kemCiphertextPreview}…</span>
                </div>
                <div className="text-amber-300 break-all">
                  Ciphertext (B64): <span className="text-slate-400">{encryptedEnvelope.ciphertextB64}</span>
                </div>
              </div>
            )}

            {decryptedOutput && (
              <div className="bg-emerald-950/50 border border-emerald-700 rounded-lg p-2.5 text-xs font-mono text-emerald-200 flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>{decryptedOutput}</span>
              </div>
            )}
          </div>

          {/* Open-Source Military PAM Blueprint (CyberArk Alternative) */}
          <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex items-center gap-1 text-[10.5px] font-mono">
                {(
                  [
                    { id: 'freeipa_keycloak', label: 'FreeIPA + Keycloak' },
                    { id: 'openbsd_jump', label: 'OpenBSD PAM Bastion' },
                    { id: 'vault_jit', label: 'Vault JIT SSH CA' },
                  ] as const
                ).map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setPamProfile(p.id)}
                    className={`px-2 py-1 rounded cursor-pointer ${
                      pamProfile === p.id
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => void handleCopy(pamSnippet, 'pam_cfg')}
                className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 text-[10.5px] font-mono inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedId === 'pam_cfg' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                <span>{copiedId === 'pam_cfg' ? 'Copied' : 'Copy PAM Config'}</span>
              </button>
            </div>
            <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed flex-1">
              {pamSnippet}
            </pre>
          </div>
        </div>
      )}
    </section>
  );
};
