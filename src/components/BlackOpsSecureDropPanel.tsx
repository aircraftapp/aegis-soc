import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Atom,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  Filter,
  Fingerprint,
  Flame,
  KeyRound,
  Lock,
  Radar,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
  Unlock,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { formatZuluTime } from '../utils/zuluTime';

export type BlackOpsDropChannel = 'COVERT_ASSET' | 'SILENT_RECON';
export type BlackOpsDropClassification = 'BLACK-OPS // NOFORN' | 'TLP:RED // EMCON-3' | 'EYES ONLY // PQC';
export type BlackOpsSecurityClassification = 'Confidential' | 'Secret' | 'Top Secret' | 'Quantum-Secured';

export const BLACK_OPS_SECURITY_CLASSIFICATIONS: readonly BlackOpsSecurityClassification[] = [
  'Confidential',
  'Secret',
  'Top Secret',
  'Quantum-Secured',
] as const;

export interface BlackOpsDropRecord {
  id: string;
  timestampZ: string;
  channel: BlackOpsDropChannel;
  assetCodename: string;
  sector: string;
  classification: BlackOpsDropClassification;
  securityClassification: BlackOpsSecurityClassification;
  cipherSuite: 'ML-KEM-1024 + ChaCha20-Poly1305' | 'ETSI-QKD-014 + AES-256-GCM' | 'X25519-MLKEM768 + AEGIS-256';
  emconTag: 'EMCON-3 SILENT' | 'EMCON-2 SINKHOLE' | 'EMCON-1 TARPIT';
  rfEchoDbm: number;
  originVector: string;
  sinkholeNode: string;
  severity: 'critical' | 'high' | 'medium';
  ciphertextHex: string;
  decryptedPayload: string;
  sha256Digest: string;
  keyFingerprint: string;
  mitreRef: string;
  isFresh?: boolean;
}

interface BlackOpsSecureDropPanelProps {
  isStreaming: boolean;
  speed: number;
  clearTrigger: number;
  onDropCountChange?: (count: number) => void;
  onEscalateToHunt?: (record: BlackOpsDropRecord) => void;
}

function deterministicHex(seed: string, len: number): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  let out = '';
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 16777619);
    h2 = Math.imul(h2 ^ (ch + i * 7), 2246822519);
  }
  while (out.length < len) {
    h1 = Math.imul(h1 ^ (h2 >>> 5), 2654435761);
    h2 = Math.imul(h2 ^ (h1 >>> 3), 1597334677);
    out += ((h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0'));
  }
  return out.slice(0, len).toUpperCase();
}

function formatKeyFingerprint(
  hex32: string,
  format: 'sha256_colon' | 'pgp_blocks' | 'compact'
): string {
  const clean = hex32.replace(/[^0-9A-F]/gi, '').toUpperCase().padEnd(32, '0').slice(0, 32);
  if (format === 'sha256_colon') {
    return `SHA256:${clean.match(/.{1,2}/g)?.slice(0, 12).join(':') ?? clean}`;
  }
  if (format === 'pgp_blocks') {
    return clean.match(/.{1,4}/g)?.slice(0, 8).join(' ') ?? clean;
  }
  return `PQC-FP://${clean.slice(0, 8)}-${clean.slice(8, 16)}-${clean.slice(16, 24)}`;
}

const DROP_TEMPLATES: Array<
  Omit<
    BlackOpsDropRecord,
    'id' | 'timestampZ' | 'ciphertextHex' | 'sha256Digest' | 'keyFingerprint' | 'isFresh'
  >
> = [
  {
    channel: 'COVERT_ASSET',
    assetCodename: 'OBSD-TAP-07',
    sector: 'EU-WEST · DARK-FIBER SPAN',
    classification: 'TLP:RED // EMCON-3',
    securityClassification: 'Top Secret',
    cipherSuite: 'ML-KEM-1024 + ChaCha20-Poly1305',
    emconTag: 'EMCON-3 SILENT',
    rfEchoDbm: -99.2,
    originVector: 'AS49505 · 185.220.101.44:443',
    sinkholeNode: '198.18.0.66 · pflog0 WORM',
    severity: 'critical',
    decryptedPayload:
      'Silent-drop triggered on covert OpenBSD PF anchor <blackops_emcon>; zero TCP-RST/ICMP reflection emitted; full TLS JA4 ClientHello sealed to optical SPAN.',
    mitreRef: 'MITRE Engage EAC0016 · T1071.001',
  },
  {
    channel: 'SILENT_RECON',
    assetCodename: 'SPECTER-BGP-11',
    sector: 'TRANSATLANTIC · MPLS EDGE LSR',
    classification: 'BLACK-OPS // NOFORN',
    securityClassification: 'Secret',
    cipherSuite: 'ETSI-QKD-014 + AES-256-GCM',
    emconTag: 'EMCON-2 SINKHOLE',
    rfEchoDbm: -98.6,
    originVector: 'AS202425 · RPKI-INVALID /24',
    sinkholeNode: '198.18.0.66 · passive-rx',
    severity: 'high',
    decryptedPayload:
      'Passive BGP-LS & BMP tap detected covert /24 sub-prefix hijack probe targeting sovereign SWIFT settlement peer; captured silently without BGP notification.',
    mitreRef: 'MITRE ATT&CK T1584.008 · BGP Recon',
  },
  {
    channel: 'COVERT_ASSET',
    assetCodename: 'MIRAGE-GATE-01',
    sector: 'DMZ · CANARY BASTION',
    classification: 'EYES ONLY // PQC',
    securityClassification: 'Top Secret',
    cipherSuite: 'X25519-MLKEM768 + AEGIS-256',
    emconTag: 'EMCON-2 SINKHOLE',
    rfEchoDbm: -98.9,
    originVector: '91.219.236.118:54210 → :2222',
    sinkholeNode: '198.18.0.66 · honey-ssh',
    severity: 'critical',
    decryptedPayload:
      'Canary SSH-2.0 decoy accepted synthetic Ed25519 break-glass lure token; adversary shell keystrokes recorded & diverted into isolated sandbox container.',
    mitreRef: 'MITRE Engage EAC0011 · T1021.004',
  },
  {
    channel: 'SILENT_RECON',
    assetCodename: 'PHANTOM-PLC-03',
    sector: 'OT PURDUE L2 · QGW DIODE',
    classification: 'TLP:RED // EMCON-3',
    securityClassification: 'Quantum-Secured',
    cipherSuite: 'ETSI-QKD-014 + AES-256-GCM',
    emconTag: 'EMCON-3 SILENT',
    rfEchoDbm: -99.4,
    originVector: '172.18.240.88 → Modbus FC03',
    sinkholeNode: 'qg-ot-rupture-qgw · L2-TRAP',
    severity: 'high',
    decryptedPayload:
      'Zero-emission passive OT tap observed unauthorized S7comm/Modbus register enumeration against honey-PLC; packet mirrored through unidirectional optical diode.',
    mitreRef: 'MITRE Engage EAC0019 · T0846',
  },
  {
    channel: 'SILENT_RECON',
    assetCodename: 'GHOST-DNS-09',
    sector: 'ANYCAST EDGE · RPZ PASSIVE',
    classification: 'BLACK-OPS // NOFORN',
    securityClassification: 'Confidential',
    cipherSuite: 'ML-KEM-1024 + ChaCha20-Poly1305',
    emconTag: 'EMCON-1 TARPIT',
    rfEchoDbm: -97.8,
    originVector: 'AS135905 · DoH TXT Entropy 4.82',
    sinkholeNode: '198.18.0.66 · rpz-tarpit',
    severity: 'medium',
    decryptedPayload:
      'Passive DNSSEC/DoH sensor flagged low-and-slow base32 TXT exfiltration beacon (62s jitter); session throttled into FreeBSD dummynet 8Kbit/s tarpit.',
    mitreRef: 'MITRE ATT&CK T1048.003 · Covert Exfil',
  },
  {
    channel: 'COVERT_ASSET',
    assetCodename: 'BLACK-MIRROR-04',
    sector: 'VAULT · CANARY S3/PAM',
    classification: 'EYES ONLY // PQC',
    securityClassification: 'Quantum-Secured',
    cipherSuite: 'X25519-MLKEM768 + AEGIS-256',
    emconTag: 'EMCON-2 SINKHOLE',
    rfEchoDbm: -99.1,
    originVector: '45.142.120.77 · OIDC Lure',
    sinkholeNode: '198.18.0.66 · vault-canary',
    severity: 'critical',
    decryptedPayload:
      'Watermarked honey-credential GHOST-KEY presented at Break-Glass PAM endpoint; silent telemetry beacon embedded in synthetic response payload.',
    mitreRef: 'MITRE Engage EAC0015 · T1552',
  },
  {
    channel: 'COVERT_ASSET',
    assetCodename: 'VEIL-TLS-05',
    sector: 'INGRESS · PASSIVE JA4 SPAN',
    classification: 'TLP:RED // EMCON-3',
    securityClassification: 'Confidential',
    cipherSuite: 'ML-KEM-1024 + ChaCha20-Poly1305',
    emconTag: 'EMCON-3 SILENT',
    rfEchoDbm: -98.3,
    originVector: 'AS398324 · TLSv1.3 JA4 t13d1516',
    sinkholeNode: '198.18.0.66 · ja4-archive',
    severity: 'medium',
    decryptedPayload:
      'Covert optical tap archived anomalous TLS 1.3 cipher-order fingerprint probing sovereign API gateway without triggering active WAF challenge.',
    mitreRef: 'MITRE ATT&CK T1595.002 · Passive Fingerprinting',
  },
  {
    channel: 'SILENT_RECON',
    assetCodename: 'WRAITH-NET-12',
    sector: 'CORE · MPLS FLOW MIRROR',
    classification: 'BLACK-OPS // NOFORN',
    securityClassification: 'Secret',
    cipherSuite: 'X25519-MLKEM768 + AEGIS-256',
    emconTag: 'EMCON-2 SINKHOLE',
    rfEchoDbm: -98.8,
    originVector: 'AS9009 · 194.26.135.19 → GRE/47',
    sinkholeNode: '198.18.0.66 · ipfix-shadow',
    severity: 'high',
    decryptedPayload:
      'Silent NetFlow/IPFIX collector isolated covert GRE keepalive sweep across sovereign WAN loopback range; beacon diverted to ghost routing table.',
    mitreRef: 'MITRE Engage EAC0018 · T1572',
  },
];

function createDropRecord(seedIdx: number, isFresh = false): BlackOpsDropRecord {
  const tpl = DROP_TEMPLATES[seedIdx % DROP_TEMPLATES.length];
  const now = new Date();
  const id = `DROP-${now.getTime().toString(36).toUpperCase().slice(-5)}-${String(seedIdx).padStart(2, '0')}`;
  const salt = `${id}|${tpl.assetCodename}|${now.getMilliseconds()}`;
  const rawHex = deterministicHex(salt, 48);
  const formattedHex = rawHex.match(/.{1,4}/g)?.join(' ') || rawHex;

  const rawFp = deterministicHex(`KEYFP|${salt}|${tpl.cipherSuite}`, 32);

  return {
    ...tpl,
    id,
    timestampZ: formatZuluTime(now),
    rfEchoDbm: Number((tpl.rfEchoDbm + (Math.random() - 0.5) * 0.4).toFixed(1)),
    ciphertextHex: formattedHex,
    sha256Digest: deterministicHex(`SHA256|${salt}`, 32),
    keyFingerprint: formatKeyFingerprint(rawFp, 'sha256_colon'),
    isFresh,
  };
}

export const BlackOpsSecureDropPanel: React.FC<BlackOpsSecureDropPanelProps> = ({
  isStreaming,
  speed,
  clearTrigger,
  onDropCountChange,
  onEscalateToHunt,
}) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [drops, setDrops] = useState<BlackOpsDropRecord[]>(() =>
    Array.from({ length: 8 }, (_, i) => createDropRecord(i, false))
  );
  const [channelFilter, setChannelFilter] = useState<'ALL' | BlackOpsDropChannel>('ALL');
  const [classificationFilter, setClassificationFilter] = useState<'ALL' | BlackOpsSecurityClassification>('ALL');
  const [isDecrypted, setIsDecrypted] = useState<boolean>(true);
  const [sessionKeyId, setSessionKeyId] = useState<string>(() => `MLKEM-${deterministicHex('INIT-KEY', 8)}`);
  const [keyEpoch, setKeyEpoch] = useState<number>(1);
  const [fingerprintFormat, setFingerprintFormat] = useState<'sha256_colon' | 'pgp_blocks' | 'compact'>('sha256_colon');
  const [copiedFingerprint, setCopiedFingerprint] = useState<boolean>(false);
  const [selectedDrop, setSelectedDrop] = useState<BlackOpsDropRecord | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const counterRef = useRef<number>(8);
  const noticeTimerRef = useRef<number | null>(null);
  const prevClearTriggerRef = useRef<number>(clearTrigger);

  const flashNotice = (msg: string) => {
    setStatusNotice(msg);
    if (noticeTimerRef.current) window.clearTimeout(noticeTimerRef.current);
    noticeTimerRef.current = window.setTimeout(() => setStatusNotice(null), 3200);
  };

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current) window.clearTimeout(noticeTimerRef.current);
    };
  }, []);

  useEffect(() => {
    onDropCountChange?.(drops.length);
  }, [drops.length, onDropCountChange]);

  // Sync with parent drawer clear button
  useEffect(() => {
    if (clearTrigger !== prevClearTriggerRef.current) {
      prevClearTriggerRef.current = clearTrigger;
      setDrops([]);
      setSelectedDrop(null);
    }
  }, [clearTrigger]);

  // Live covert stream simulation synchronized to drawer streaming state & speed
  useEffect(() => {
    if (!isStreaming) return;
    const intervalMs = Math.max(1400, Math.round(4800 / Math.max(1, speed)));
    const timer = window.setInterval(() => {
      const idx = counterRef.current++;
      const next = createDropRecord(idx, true);
      setDrops((prev) => [next, ...prev.map((d) => ({ ...d, isFresh: false }))].slice(0, 32));
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [isStreaming, speed]);

  const channelScopedDrops = useMemo(
    () => (channelFilter === 'ALL' ? drops : drops.filter((d) => d.channel === channelFilter)),
    [channelFilter, drops]
  );

  const filteredDrops = useMemo(
    () =>
      classificationFilter === 'ALL'
        ? channelScopedDrops
        : channelScopedDrops.filter((d) => d.securityClassification === classificationFilter),
    [channelScopedDrops, classificationFilter]
  );

  const classificationCounts = useMemo(() => {
    const counts: Record<BlackOpsSecurityClassification, number> = {
      Confidential: 0,
      Secret: 0,
      'Top Secret': 0,
      'Quantum-Secured': 0,
    };
    for (const d of channelScopedDrops) {
      counts[d.securityClassification] += 1;
    }
    return counts;
  }, [channelScopedDrops]);

  const getClassificationLabel = (tier: BlackOpsSecurityClassification): string => {
    if (!isFr) return tier;
    switch (tier) {
      case 'Confidential':
        return 'Confidentiel';
      case 'Secret':
        return 'Secret';
      case 'Top Secret':
        return 'Très Secret';
      case 'Quantum-Secured':
        return 'Quantique-Sécurisé';
    }
  };

  const getClassificationStyle = (tier: BlackOpsSecurityClassification): string => {
    switch (tier) {
      case 'Confidential':
        return isSocLight
          ? 'bg-sky-50 border-sky-300 text-sky-800'
          : 'bg-sky-950/60 border-sky-700/70 text-sky-300';
      case 'Secret':
        return isSocLight
          ? 'bg-amber-50 border-amber-300 text-amber-800'
          : 'bg-amber-950/60 border-amber-700/70 text-amber-300';
      case 'Top Secret':
        return isSocLight
          ? 'bg-rose-50 border-rose-300 text-rose-800'
          : 'bg-rose-950/65 border-rose-700/80 text-rose-300';
      case 'Quantum-Secured':
        return isSocLight
          ? 'bg-violet-50 border-violet-300 text-violet-800'
          : 'bg-violet-950/65 border-violet-600/80 text-violet-300';
    }
  };

  const getClassificationActiveAnimClass = (tier: 'ALL' | BlackOpsSecurityClassification): string => {
    switch (tier) {
      case 'ALL':
        return 'blackops-class-badge-active-all';
      case 'Confidential':
        return 'blackops-class-badge-active-confidential';
      case 'Secret':
        return 'blackops-class-badge-active-secret';
      case 'Top Secret':
        return 'blackops-class-badge-active-top-secret';
      case 'Quantum-Secured':
        return 'blackops-class-badge-active-quantum';
    }
  };

  const sessionFingerprintHex = useMemo(
    () => deterministicHex(`SESSION-FP|${sessionKeyId}|EPOCH-${keyEpoch}`, 32),
    [sessionKeyId, keyEpoch]
  );

  const formattedSessionFingerprint = useMemo(
    () => formatKeyFingerprint(sessionFingerprintHex, fingerprintFormat),
    [sessionFingerprintHex, fingerprintFormat]
  );

  const fingerprintMatrixCells = useMemo(() => {
    const cells: Array<{ x: number; y: number; active: boolean; accent: boolean }> = [];
    for (let i = 0; i < 24; i += 1) {
      const nib = parseInt(sessionFingerprintHex[i % sessionFingerprintHex.length] || '0', 16);
      cells.push({
        x: (i % 8) * 5,
        y: Math.floor(i / 8) * 5,
        active: nib >= 5,
        accent: nib >= 12,
      });
    }
    return cells;
  }, [sessionFingerprintHex]);

  const stats = useMemo(() => {
    const assetCount = drops.filter((d) => d.channel === 'COVERT_ASSET').length;
    const reconCount = drops.filter((d) => d.channel === 'SILENT_RECON').length;
    const avgDbm =
      drops.length > 0
        ? (drops.reduce((acc, d) => acc + d.rfEchoDbm, 0) / drops.length).toFixed(1)
        : '-99.0';
    return { assetCount, reconCount, avgDbm };
  }, [drops]);

  const handleInjectCovertDrop = () => {
    const idx = counterRef.current++;
    const fresh = createDropRecord(idx, true);
    setDrops((prev) => [fresh, ...prev.map((d) => ({ ...d, isFresh: false }))].slice(0, 32));
    setSelectedDrop(fresh);
    flashNotice(
      isFr
        ? `Dépôt chiffré ${fresh.id} capturé (${fresh.assetCodename})`
        : `Encrypted drop ${fresh.id} captured (${fresh.assetCodename})`
    );
  };

  const handleRotateEphemeralKey = () => {
    const nextKey = `MLKEM-${deterministicHex(`REKEY-${Date.now()}`, 8)}`;
    setSessionKeyId(nextKey);
    setKeyEpoch((e) => e + 1);
    flashNotice(
      isFr
        ? `Clé éphémère PQC renouvelée : ${nextKey} (empreinte recalculée)`
        : `Ephemeral PQC session key rotated: ${nextKey} (fingerprint refreshed)`
    );
  };

  const handleCopySessionFingerprint = () => {
    navigator.clipboard?.writeText(formattedSessionFingerprint).catch(() => {});
    setCopiedFingerprint(true);
    window.setTimeout(() => setCopiedFingerprint(false), 1600);
    flashNotice(
      isFr
        ? 'Empreinte de clé chiffrée PQC copiée dans le presse-papiers'
        : 'Encrypted PQC key fingerprint copied to clipboard'
    );
  };

  const handleZeroizeBuffer = () => {
    setDrops([]);
    setSelectedDrop(null);
    flashNotice(
      isFr
        ? 'Tampon éphémère Black Ops effacé (zéroïsation RAM vérifiée)'
        : 'Black Ops ephemeral drop buffer zeroized (RAM scrub verified)'
    );
  };

  const handleCopyEnvelope = (record: BlackOpsDropRecord) => {
    const envelope = JSON.stringify(
      {
        id: record.id,
        utc: record.timestampZ,
        securityClassification: record.securityClassification,
        classification: record.classification,
        sessionKeyId,
        sessionKeyFingerprint: formattedSessionFingerprint,
        dropKeyFingerprint: record.keyFingerprint,
        cipherSuite: record.cipherSuite,
        emconTag: record.emconTag,
        ciphertextHex: record.ciphertextHex,
        sha256Digest: record.sha256Digest,
      },
      null,
      2
    );
    navigator.clipboard?.writeText(envelope).catch(() => {});
    setCopiedId(record.id);
    window.setTimeout(() => setCopiedId(null), 1600);
  };

  const handleExportWormBundle = () => {
    const nowIso = new Date().toISOString();
    const payload = {
      schema: 'AEGISCORE-BLACKOPS-SECURE-DROP-V1',
      generatedUtc: nowIso,
      sessionKeyId,
      sessionKeyEpoch: keyEpoch,
      sessionKeyFingerprint: formattedSessionFingerprint,
      securityClassificationFilter: classificationFilter,
      emconBaselineDbm: `${stats.avgDbm} dBm`,
      totalRecords: filteredDrops.length,
      records: filteredDrops.map((r) => ({
        id: r.id,
        timestampZ: r.timestampZ,
        channel: r.channel,
        assetCodename: r.assetCodename,
        securityClassification: r.securityClassification,
        classification: r.classification,
        cipherSuite: r.cipherSuite,
        keyFingerprint: r.keyFingerprint,
        emconTag: r.emconTag,
        rfEchoDbm: r.rfEchoDbm,
        originVector: r.originVector,
        sinkholeNode: r.sinkholeNode,
        ciphertextHex: r.ciphertextHex,
        decryptedPayload: isDecrypted ? r.decryptedPayload : '[REDACTED_SEALED_MODE]',
        sha256Digest: r.sha256Digest,
        mitreRef: r.mitreRef,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-blackops-secure-drop-${nowIso.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    flashNotice(
      isFr
        ? `Archive WORM exportée (${filteredDrops.length} dépôts scellés)`
        : `Exported WORM drop bundle (${filteredDrops.length} sealed records)`
    );
  };

  return (
    <div
      data-testid="blackops-secure-drop-panel"
      className={`flex flex-col flex-1 min-h-0 space-y-2.5 font-mono ${
        isSocLight ? 'text-slate-900' : 'text-slate-100'
      }`}
    >
      {/* Top Secure Drop Command Strip */}
      <div
        className={`rounded-lg border px-3 py-2 flex flex-wrap items-center justify-between gap-2 shrink-0 ${
          isSocLight
            ? 'bg-emerald-50/70 border-emerald-200'
            : 'bg-slate-900/90 border-emerald-900/70'
        }`}
      >
        <div className="flex flex-wrap items-center gap-2 text-[11px] min-w-0">
          <span className="inline-flex items-center gap-1.5 font-bold text-emerald-400">
            <EyeOff className="w-3.5 h-3.5 shrink-0" />
            <span>{isFr ? 'SAS DÉPÔT SÉCURISÉ BLACK OPS' : 'BLACK OPS SECURE DROP'}</span>
          </span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span className="text-slate-400 tabular-nums">KEY: <strong className="text-cyan-300">{sessionKeyId}</strong></span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span className="text-slate-400 tabular-nums">
            RF FLOOR: <strong className="text-emerald-400">{stats.avgDbm} dBm</strong>
          </span>
          <span aria-hidden="true" className="text-slate-600 hidden sm:inline">·</span>
          {/* Compact Inline Zero-Emission Sparkline SVG */}
          <svg
            viewBox="0 0 84 16"
            width="84"
            height="16"
            aria-hidden="true"
            className="hidden sm:inline-block shrink-0"
          >
            <line x1="0" y1="8" x2="84" y2="8" stroke="rgba(16,185,129,0.22)" strokeWidth="1" />
            <polyline
              fill="none"
              stroke="#10b981"
              strokeWidth="1.4"
              points="0,9 10,8 18,9 24,4 28,11 34,8 46,8 56,9 62,5 66,10 74,8 84,8"
            />
          </svg>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
          <button
            type="button"
            onClick={() => setIsDecrypted((v) => !v)}
            className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer whitespace-nowrap transition-colors ${
              isDecrypted
                ? 'bg-emerald-950/80 border-emerald-600/80 text-emerald-200 font-semibold'
                : 'bg-amber-950/70 border-amber-700/80 text-amber-200 font-semibold'
            }`}
          >
            {isDecrypted ? <Unlock className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
            <span>
              {isDecrypted
                ? isFr
                  ? 'Déchiffré (PQC)'
                  : 'Decrypted (PQC)'
                : isFr
                  ? 'Chiffré Scellé'
                  : 'Sealed Ciphertext'}
            </span>
          </button>

          <button
            type="button"
            onClick={handleRotateEphemeralKey}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 cursor-pointer whitespace-nowrap"
            title={isFr ? 'Rotation immédiate clé éphémère ML-KEM-1024' : 'Rotate ephemeral ML-KEM-1024 session key'}
          >
            <RefreshCw className="w-3 h-3" />
            <span>{isFr ? 'Rekey PQC' : 'Rekey PQC'}</span>
          </button>

          <button
            type="button"
            data-testid="blackops-inject-drop-btn"
            onClick={handleInjectCovertDrop}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-950/70 hover:bg-rose-900/70 border border-rose-700/80 text-rose-200 font-semibold cursor-pointer whitespace-nowrap"
          >
            <Flame className="w-3 h-3" />
            <span>{isFr ? 'Simuler Dépôt' : 'Inject Drop'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportWormBundle}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3 h-3" />
            <span>WORM JSON</span>
          </button>

          <button
            type="button"
            onClick={handleZeroizeBuffer}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-950 hover:bg-rose-950/70 border border-slate-700 hover:border-rose-700 text-slate-400 hover:text-rose-200 cursor-pointer whitespace-nowrap"
            title={isFr ? 'Zéroïser le tampon éphémère' : 'Zeroize ephemeral drop buffer'}
          >
            <Trash2 className="w-3 h-3" />
            <span>{isFr ? 'Zéroïser' : 'Zeroize'}</span>
          </button>
        </div>
      </div>

      {/* Encrypted Key Fingerprint Display Bar */}
      <div
        data-testid="blackops-key-fingerprint-display"
        className={`blackops-fingerprint-bar rounded-lg border px-3 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[10.5px] shrink-0 ${
          isSocLight
            ? 'bg-slate-50 border-slate-300 text-slate-800'
            : 'bg-slate-950/90 border-cyan-900/60 text-slate-200'
        }`}
      >
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          {/* Deterministic Mini Visual Key Matrix SVG */}
          <svg
            viewBox="0 0 40 15"
            width="40"
            height="15"
            aria-hidden="true"
            className="shrink-0 rounded-sm border border-cyan-800/60 bg-slate-950 p-[1px]"
          >
            {fingerprintMatrixCells.map((cell, idx) => (
              <rect
                key={idx}
                x={cell.x + 0.5}
                y={cell.y + 0.5}
                width="3.6"
                height="3.6"
                rx="0.6"
                fill={
                  cell.accent
                    ? '#22d3ee'
                    : cell.active
                      ? '#10b981'
                      : 'rgba(51,65,85,0.35)'
                }
              />
            ))}
          </svg>

          <span className="inline-flex items-center gap-1 font-semibold text-cyan-400 whitespace-nowrap">
            <Fingerprint className="w-3.5 h-3.5 shrink-0" />
            <span>{isFr ? 'EMPREINTE CLÉ PQC' : 'KEY FINGERPRINT'}</span>
          </span>

          <code
            key={`${sessionKeyId}-${fingerprintFormat}`}
            className={`blackops-fingerprint-rotated px-2 py-0.5 rounded border text-[10.5px] tracking-wider tabular-nums select-all ${
              isSocLight
                ? 'bg-white border-slate-300 text-slate-900'
                : 'bg-slate-900/95 border-slate-800 text-cyan-200'
            }`}
          >
            {formattedSessionFingerprint}
          </code>

          <span className={`tabular-nums whitespace-nowrap ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
            {`ML-KEM-1024 · EPOCH #${String(keyEpoch).padStart(2, '0')} · ETSI-QKD-014`}
          </span>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <div
            className={`inline-flex items-center p-0.5 rounded border text-[10px] ${
              isSocLight ? 'bg-white border-slate-300' : 'bg-slate-900 border-slate-800'
            }`}
            role="group"
            aria-label={isFr ? 'Format d’empreinte de clé' : 'Key fingerprint format'}
          >
            {(
              [
                { id: 'sha256_colon', label: 'SHA-256' },
                { id: 'pgp_blocks', label: '4×4 HEX' },
                { id: 'compact', label: 'FIPS-203' },
              ] as const
            ).map((fmt) => (
              <button
                key={fmt.id}
                type="button"
                onClick={() => setFingerprintFormat(fmt.id)}
                className={`px-1.5 py-0.5 rounded cursor-pointer transition-colors whitespace-nowrap ${
                  fingerprintFormat === fmt.id
                    ? isSocLight
                      ? 'bg-cyan-100 text-cyan-900 font-bold'
                      : 'bg-cyan-950/90 text-cyan-200 font-bold'
                    : isSocLight
                      ? 'text-slate-600 hover:text-slate-900'
                      : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {fmt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            data-testid="blackops-copy-fingerprint-btn"
            onClick={handleCopySessionFingerprint}
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border cursor-pointer whitespace-nowrap transition-colors ${
              isSocLight
                ? 'bg-white hover:bg-slate-100 border-slate-300 text-slate-700'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            {copiedFingerprint ? (
              <>
                <Check className="w-3 h-3 text-emerald-400" />
                <span className="text-emerald-400 font-semibold">{isFr ? 'Copié' : 'Copied'}</span>
              </>
            ) : (
              <>
                <Copy className="w-3 h-3 text-cyan-400" />
                <span>{isFr ? 'Copier' : 'Copy FP'}</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Interactive Animated Security Classification Badge Selector + Channel Filters */}
      <div
        className={`flex flex-col gap-2 text-[11px] pb-2 border-b shrink-0 ${
          isSocLight ? 'border-slate-200' : 'border-slate-800'
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          {/* Interactive Animated Security Classification Badge Selector */}
          <div
            data-testid="blackops-classification-badge-selector"
            role="radiogroup"
            aria-label={
              isFr
                ? 'Sélecteur animé de classification de sécurité Black Ops'
                : 'Interactive animated Black Ops security classification badge selector'
            }
            className="flex flex-wrap items-center gap-1.5"
          >
            <span
              className={`inline-flex items-center gap-1 text-[10.5px] font-semibold mr-0.5 whitespace-nowrap ${
                isSocLight ? 'text-slate-600' : 'text-slate-400'
              }`}
            >
              <Filter className="w-3 h-3 text-emerald-400 shrink-0" />
              <span>{isFr ? 'Classification :' : 'Classification:'}</span>
            </span>

            {(
              [
                {
                  id: 'ALL' as const,
                  label: isFr ? 'Toutes' : 'All Tiers',
                  count: channelScopedDrops.length,
                  icon: Shield,
                },
                {
                  id: 'Confidential' as const,
                  label: getClassificationLabel('Confidential'),
                  count: classificationCounts.Confidential,
                  icon: Lock,
                },
                {
                  id: 'Secret' as const,
                  label: getClassificationLabel('Secret'),
                  count: classificationCounts.Secret,
                  icon: ShieldAlert,
                },
                {
                  id: 'Top Secret' as const,
                  label: getClassificationLabel('Top Secret'),
                  count: classificationCounts['Top Secret'],
                  icon: Flame,
                },
                {
                  id: 'Quantum-Secured' as const,
                  label: getClassificationLabel('Quantum-Secured'),
                  count: classificationCounts['Quantum-Secured'],
                  icon: Atom,
                },
              ] as const
            ).map((badge) => {
              const Icon = badge.icon;
              const isActive = classificationFilter === badge.id;
              const colorCls =
                badge.id === 'ALL'
                  ? isSocLight
                    ? 'bg-emerald-100 border-emerald-500 text-emerald-900'
                    : 'bg-emerald-950/85 border-emerald-500/80 text-emerald-200'
                  : getClassificationStyle(badge.id);

              return (
                <button
                  key={badge.id}
                  type="button"
                  role="radio"
                  aria-checked={isActive}
                  data-testid={`blackops-class-badge-${badge.id.toLowerCase().replace(/\s+/g, '-')}`}
                  onClick={() => setClassificationFilter(badge.id)}
                  className={`blackops-class-badge inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[10.5px] cursor-pointer whitespace-nowrap ${
                    isActive
                      ? `${colorCls} font-bold ${getClassificationActiveAnimClass(badge.id)}`
                      : isSocLight
                        ? 'bg-white border-slate-300 text-slate-600 hover:border-slate-400 hover:text-slate-900'
                        : 'bg-slate-950/90 border-slate-800 text-slate-400 hover:border-slate-600 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3 h-3 shrink-0" />
                  <span>{badge.label}</span>
                  <span
                    className={`tabular-nums text-[10px] ${
                      isActive ? 'opacity-95 font-bold' : 'opacity-65'
                    }`}
                  >
                    {badge.count}
                  </span>
                </button>
              );
            })}

            {/* Synchronized Accessible Classification Dropdown */}
            <select
              id="blackops-security-classification-select"
              data-testid="blackops-classification-filter"
              aria-label={
                isFr
                  ? 'Filtrer les dépôts Black Ops par classification de sécurité'
                  : 'Filter Black Ops drops by security classification'
              }
              value={classificationFilter}
              onChange={(e) =>
                setClassificationFilter(e.target.value as 'ALL' | BlackOpsSecurityClassification)
              }
              className={`px-2 py-1 rounded border text-[10.5px] font-semibold cursor-pointer focus:outline-none focus:ring-1 focus:ring-emerald-500 transition-colors ${
                classificationFilter !== 'ALL'
                  ? getClassificationStyle(classificationFilter)
                  : isSocLight
                    ? 'bg-white border-slate-300 text-slate-800 hover:border-slate-400'
                    : 'bg-slate-950 border-slate-700 text-slate-200 hover:border-emerald-700/80'
              }`}
            >
              <option value="ALL">
                {isFr
                  ? `Toutes classifications (${channelScopedDrops.length})`
                  : `All Classifications (${channelScopedDrops.length})`}
              </option>
              {BLACK_OPS_SECURITY_CLASSIFICATIONS.map((tier) => (
                <option key={tier} value={tier}>
                  {`${getClassificationLabel(tier)} (${classificationCounts[tier]})`}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                {
                  id: 'ALL' as const,
                  label: isFr ? `Tous les flux (${drops.length})` : `All Drops (${drops.length})`,
                  icon: Shield,
                },
                {
                  id: 'COVERT_ASSET' as const,
                  label: isFr ? `Actifs Furtifs (${stats.assetCount})` : `Covert Assets (${stats.assetCount})`,
                  icon: Lock,
                },
                {
                  id: 'SILENT_RECON' as const,
                  label: isFr ? `Recon Silencieuse (${stats.reconCount})` : `Silent Recon (${stats.reconCount})`,
                  icon: Radar,
                },
              ] as const
            ).map((ch) => {
              const Icon = ch.icon;
              const active = channelFilter === ch.id;
              return (
                <button
                  key={ch.id}
                  type="button"
                  onClick={() => setChannelFilter(ch.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded border cursor-pointer whitespace-nowrap transition-colors ${
                    active
                      ? isSocLight
                        ? 'bg-emerald-100 border-emerald-500 text-emerald-900 font-semibold'
                        : 'bg-emerald-950/80 border-emerald-600/70 text-emerald-200 font-semibold'
                      : isSocLight
                        ? 'bg-white border-slate-300 text-slate-600 hover:text-slate-900'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3 h-3 shrink-0" />
                  <span>{ch.label}</span>
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2 text-[10.5px]">
            {statusNotice ? (
              <span className={isSocLight ? 'text-emerald-700 font-semibold' : 'text-emerald-300 font-semibold'}>
                {statusNotice}
              </span>
            ) : (
              <span className="text-slate-500">
                {isFr
                  ? 'Cliquez sur un dépôt pour inspecter l’empreinte PQC & le digest SHA-256'
                  : 'Select any drop to inspect PQC key fingerprint & SHA-256 chain digest'}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Live Encrypted Covert Drop Feed */}
      <div className="overflow-y-auto flex-1 min-h-[135px] space-y-1.5 pr-1 text-[11px]">
        {filteredDrops.length === 0 ? (
          <div
            className={`p-6 rounded-lg border text-center space-y-2 ${
              isSocLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800 bg-slate-900/60'
            }`}
          >
            <div className={isSocLight ? 'text-slate-600' : 'text-slate-400'}>
              {drops.length > 0
                ? isFr
                  ? `Aucun dépôt ne correspond à la classification « ${
                      classificationFilter === 'ALL'
                        ? 'Toutes'
                        : getClassificationLabel(classificationFilter)
                    } » sur ce canal.`
                  : `No encrypted drops match the "${classificationFilter}" classification filter on this channel.`
                : isFr
                  ? 'Tampon Black Ops zéroïsé — aucun dépôt actif en mémoire.'
                  : 'Black Ops drop buffer zeroized — no active encrypted drops in memory.'}
            </div>
            <div className="flex items-center justify-center gap-2">
              {drops.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setChannelFilter('ALL');
                    setClassificationFilter('ALL');
                  }}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-200 text-xs font-semibold cursor-pointer"
                >
                  {isFr ? 'Réinitialiser les filtres' : 'Reset Filters'}
                </button>
              )}
              <button
                type="button"
                onClick={handleInjectCovertDrop}
                className="px-3 py-1.5 rounded bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-200 text-xs font-semibold cursor-pointer"
              >
                {isFr ? 'Capturer Dépôt Chiffré' : 'Capture Encrypted Drop'}
              </button>
            </div>
          </div>
        ) : (
          filteredDrops.map((rec) => {
            const isSelected = selectedDrop?.id === rec.id;
            const isCrit = rec.severity === 'critical';
            const isRecon = rec.channel === 'SILENT_RECON';
            return (
              <div
                key={rec.id}
                role="button"
                tabIndex={0}
                onClick={() => setSelectedDrop(isSelected ? null : rec)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedDrop(isSelected ? null : rec);
                  }
                }}
                className={`rounded-lg border px-3 py-2 cursor-pointer transition-colors grid grid-cols-1 lg:grid-cols-12 items-center gap-1.5 lg:gap-2 ${
                  rec.isFresh ? 'telemetry-stream-node-fresh' : ''
                } ${
                  isSelected
                    ? isSocLight
                      ? 'bg-emerald-50 border-emerald-500'
                      : 'bg-emerald-950/45 border-emerald-500/80'
                    : isCrit
                      ? isSocLight
                        ? 'bg-white border-rose-300 hover:bg-rose-50/40'
                        : 'bg-slate-900/90 border-rose-800/70 hover:bg-slate-900'
                      : isSocLight
                        ? 'bg-white border-slate-200 hover:border-emerald-400'
                        : 'bg-slate-900/75 border-slate-800 hover:border-emerald-800/70'
                }`}
              >
                <div className="lg:col-span-3 flex items-center gap-2 min-w-0">
                  {isRecon ? (
                    <Radar className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  ) : (
                    <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  )}
                  <span className="text-slate-400 tabular-nums whitespace-nowrap">{rec.timestampZ}</span>
                  <span className={`font-bold truncate ${isSocLight ? 'text-emerald-800' : 'text-emerald-300'}`}>
                    {rec.assetCodename}
                  </span>
                </div>

                <div className="lg:col-span-3 flex flex-wrap items-center gap-1.5 whitespace-nowrap">
                  <span
                    className={`px-1.5 py-0.5 rounded border text-[10px] font-bold tracking-tight ${getClassificationStyle(
                      rec.securityClassification
                    )}`}
                  >
                    {getClassificationLabel(rec.securityClassification)}
                  </span>
                  <span className={isRecon ? 'text-amber-400 font-semibold' : 'text-cyan-400 font-semibold'}>
                    {isRecon ? 'RECON' : 'ASSET'}
                  </span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className={isCrit ? 'text-rose-400 font-bold' : 'text-emerald-400'}>
                    {rec.rfEchoDbm} dBm
                  </span>
                </div>

                <div
                  className={`lg:col-span-2 truncate tabular-nums ${
                    isSocLight ? 'text-slate-700' : 'text-slate-300'
                  }`}
                >
                  {rec.originVector}
                </div>

                <div className="lg:col-span-4 truncate">
                  {isDecrypted ? (
                    <span
                      className={isSocLight ? 'text-slate-800' : 'text-slate-200'}
                      title={rec.decryptedPayload}
                    >
                      {rec.decryptedPayload}
                    </span>
                  ) : (
                    <span className="text-emerald-400/90 tracking-wider">
                      [PQC-SEALED] {rec.ciphertextHex}
                    </span>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Selected Secure Drop Cryptographic Inspector */}
      {selectedDrop && (
        <div className="p-3 rounded-lg bg-slate-900 border border-emerald-700/70 space-y-2 text-[11px] shrink-0">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-slate-800">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldAlert className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span className="font-bold text-slate-100">{selectedDrop.id}</span>
              <span
                className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${getClassificationStyle(
                  selectedDrop.securityClassification
                )}`}
              >
                {getClassificationLabel(selectedDrop.securityClassification)}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-rose-300 font-semibold">{selectedDrop.classification}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-emerald-300">{selectedDrop.emconTag}</span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopyEnvelope(selectedDrop)}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 cursor-pointer whitespace-nowrap"
              >
                {copiedId === selectedDrop.id ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>{isFr ? 'Enveloppe' : 'Copy Envelope'}</span>
                  </>
                )}
              </button>
              {onEscalateToHunt && (
                <button
                  type="button"
                  onClick={() => onEscalateToHunt(selectedDrop)}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-cyan-950 hover:bg-cyan-900 border border-cyan-700 text-cyan-200 font-semibold cursor-pointer whitespace-nowrap"
                >
                  <Eye className="w-3 h-3" />
                  <span>{isFr ? 'Règle Hunt' : 'Build Hunt Rule'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => setSelectedDrop(null)}
                className="text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                {isFr ? 'Fermer' : 'Close'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2 text-[10.5px]">
            <div>
              <span className="text-slate-500">Cipher: </span>
              <span className="text-cyan-300">{selectedDrop.cipherSuite}</span>
            </div>
            <div>
              <span className="text-slate-500">Sinkhole: </span>
              <span className="text-amber-300">{selectedDrop.sinkholeNode}</span>
            </div>
            <div>
              <span className="text-slate-500">MITRE: </span>
              <span className="text-purple-300">{selectedDrop.mitreRef}</span>
            </div>
            <div className="truncate">
              <span className="text-slate-500">Key FP: </span>
              <span className="text-cyan-200 tabular-nums" title={selectedDrop.keyFingerprint}>
                {selectedDrop.keyFingerprint.slice(0, 22)}…
              </span>
            </div>
            <div className="truncate">
              <span className="text-slate-500">SHA-256: </span>
              <span className="text-emerald-300 tabular-nums">{selectedDrop.sha256Digest.slice(0, 18)}…</span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2">
            <div className="p-2 rounded bg-slate-950 border border-slate-800 space-y-1">
              <div className="flex items-center gap-1 text-[10px] text-emerald-400 font-semibold">
                <KeyRound className="w-3 h-3" />
                <span>{isFr ? 'ENVELOPPE CHIFFRÉE (HEX)' : 'PQC ENCRYPTED CIPHERTEXT (HEX)'}</span>
              </div>
              <div className="text-[10px] text-emerald-300/85 break-all leading-relaxed">
                {selectedDrop.ciphertextHex}
              </div>
            </div>
            <div className="p-2 rounded bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[10px] text-cyan-400 font-semibold">
                {isDecrypted
                  ? isFr
                    ? 'CHARGE UTILE DÉCHIFFRÉE (OPÉRATIONS COUVERTES)'
                    : 'DECRYPTED COVERT PAYLOAD'
                  : isFr
                    ? 'VERROUILLÉ — DÉVERROUILLEZ POUR LIRE'
                    : 'LOCKED — TOGGLE DECRYPT TO INSPECT'}
              </div>
              <div className="text-[10.5px] text-slate-200 leading-relaxed font-sans">
                {isDecrypted
                  ? selectedDrop.decryptedPayload
                  : '████████ ██████ ████ ███████████ ██████ ████████ (PQC SEALED)'}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
