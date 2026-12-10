import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  Plus,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  XCircle,
} from 'lucide-react';

export interface GeneveNegotiationTlv {
  id: string;
  optionClass: string; // 16-bit hex e.g. '0x0104'
  optionType: string; // 7-bit type value hex 0x00..0x7F (combined with C bit as MSB)
  critical: boolean; // Bit 16 (MSB of 8-bit Type field)
  lengthWords: number; // 5-bit field (0..31) -> data bytes = lengthWords * 4
  name: string;
  vendorNamespace: string;
  dataHex: string;
  securityPurpose: string;
  enabled: boolean;
}

interface EgressPeerProfile {
  id: string;
  label: string;
  platform: string;
  maxOptLenBytes: number;
  supportsGeneve: boolean;
  supportedPairs: string[]; // `${optionClass}:${optionType}` (7-bit type)
  notes: string;
}

const EGRESS_PEER_PROFILES: EgressPeerProfile[] = [
  {
    id: 'nsxt-42',
    label: 'VMware NSX-T 4.2 Hypervisor / Edge NVE',
    platform: 'NSX-T 4.2 DFW + SmartNIC DPU',
    maxOptLenBytes: 252,
    supportsGeneve: true,
    supportedPairs: ['0x0104:0x01', '0x0104:0x02', '0x0102:0x02', '0x0108:0x04', '0x0100:0x09'],
    notes: 'Full RFC 8926 §3.5 support with DPU offload for NSX Security Group, SPIFFE, and sovereign residency TLVs.',
  },
  {
    id: 'cilium-ovn',
    label: 'Cilium eBPF 1.16 / OVN-Kubernetes Node',
    platform: 'Linux Kernel 6.8 eBPF XDP',
    maxOptLenBytes: 252,
    supportsGeneve: true,
    supportedPairs: ['0x0102:0x01', '0x0102:0x02', '0x0108:0x04', '0x0100:0x09'],
    notes: 'Native Linux/OVN option class 0x0102 + eBPF custom map parser. Does not parse proprietary NSX class 0x0104.',
  },
  {
    id: 'gwlb-ngfw',
    label: 'Cloud GWLB Inline NGFW Inspection Pool',
    platform: 'Palo Alto / Fortinet / OpenBSD Inline',
    maxOptLenBytes: 128,
    supportsGeneve: true,
    supportedPairs: ['0x0108:0x01', '0x0108:0x04', '0x0104:0x01', '0x0102:0x02'],
    notes: 'Reads Flow Cookie & ZTNA Security Group TLVs inline for zero-NAT inspection; enforces 128B hardware parser cap.',
  },
  {
    id: 'legacy-asic',
    label: 'Legacy ToR Switch ASIC (Basic GENEVE)',
    platform: 'Fixed-Pipeline Switch Silicon',
    maxOptLenBytes: 64,
    supportsGeneve: true,
    supportedPairs: ['0x0108:0x04'],
    notes: 'Parses base 8B GENEVE header and up to 64B non-critical options. Fails closed (drops) on unrecognized C=1 TLVs.',
  },
];

const INITIAL_TLVS: GeneveNegotiationTlv[] = [
  {
    id: 'tlv-nsx-sg',
    optionClass: '0x0104',
    optionType: '0x01',
    critical: true,
    lengthWords: 1,
    name: 'ZTNA Security Group Tag (PCI-CDE)',
    vendorNamespace: 'VMware NSX (0x0104)',
    dataHex: '00000401',
    securityPurpose: 'Enforces mandatory Zero-Trust micro-segmentation identity across hypervisors; fail-closed if unsupported.',
    enabled: true,
  },
  {
    id: 'tlv-spiffe',
    optionClass: '0x0102',
    optionType: '0x02',
    critical: true,
    lengthWords: 2,
    name: 'SPIFFE / mTLS Workload Attestation',
    vendorNamespace: 'Linux / OVN (0x0102)',
    dataHex: '7F4C2E1B9A7D30F4',
    securityPurpose: '64-bit cryptographic workload digest verified inline by eBPF/DFW before inner frame decapsulation.',
    enabled: true,
  },
  {
    id: 'tlv-sovereign-geo',
    optionClass: '0x0108',
    optionType: '0x04',
    critical: false,
    lengthWords: 1,
    name: 'SecNumCloud 3.2 Residency Tag',
    vendorNamespace: 'AegisCore / Cloud (0x0108)',
    dataHex: '45554652',
    securityPurpose: 'Advisory EU/FR-PA4 compliance marker for SIEM audit logging; non-critical (C=0) allows transit skipping.',
    enabled: true,
  },
  {
    id: 'tlv-int-md',
    optionClass: '0x0100',
    optionType: '0x09',
    critical: false,
    lengthWords: 3,
    name: 'In-Band Network Telemetry (INT-MD)',
    vendorNamespace: 'Experimental / IETF (0x0100)',
    dataHex: '001A4B90C2F100084E20AA11',
    securityPurpose: 'Appends hop switch ID, ingress PTP timestamp (IEEE 1588v2), and queue latency for SOC anomaly timing.',
    enabled: false,
  },
];

type TlvVerdict =
  | 'ACCEPTED'
  | 'SKIPPED_OPTIONAL'
  | 'DROP_CRITICAL_UNKNOWN'
  | 'DROP_OPT_LEN_OVERFLOW';

function padHexToWords(hex: string, words: number): string {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  const targetLen = words * 8; // 8 hex chars per 32-bit word
  if (targetLen === 0) return '';
  if (clean.length >= targetLen) return clean.slice(0, targetLen);
  return clean.padEnd(targetLen, '0');
}

function formatHexWords(hex: string): string[] {
  const chunks: string[] = [];
  for (let i = 0; i < hex.length; i += 8) {
    const w = hex.slice(i, i + 8).padEnd(8, '0');
    chunks.push(`${w.slice(0, 2)} ${w.slice(2, 4)} ${w.slice(4, 6)} ${w.slice(6, 8)}`);
  }
  return chunks;
}

export const GeneveTlvNegotiationInspector: React.FC = () => {
  const [peerId, setPeerId] = useState<string>('nsxt-42');
  const [tlvs, setTlvs] = useState<GeneveNegotiationTlv[]>(INITIAL_TLVS);
  const [selectedTlvId, setSelectedTlvId] = useState<string>(INITIAL_TLVS[0].id);
  const [vni, setVni] = useState<number>(81001);
  const [protoHex, setProtoHex] = useState<'0x6558' | '0x0800' | '0x86DD'>('0x6558');

  // Custom TLV composer state
  const [customClass, setCustomClass] = useState<string>('0x0108');
  const [customType, setCustomType] = useState<string>('0x12');
  const [customCritical, setCustomCritical] = useState<boolean>(true);
  const [customWords, setCustomWords] = useState<number>(1);
  const [customName, setCustomName] = useState<string>('DORA Forensic Flow Cookie');
  const [customDataHex, setCustomDataHex] = useState<string>('DEADBEEF');
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const peer = useMemo(
    () => EGRESS_PEER_PROFILES.find((p) => p.id === peerId) || EGRESS_PEER_PROFILES[0],
    [peerId]
  );

  const enabledTlvs = useMemo(() => tlvs.filter((t) => t.enabled), [tlvs]);

  // Evaluate RFC 8926 §3.4 & §3.5 negotiation rules per TLV + aggregate header math
  const negotiationResult = useMemo(() => {
    let runningBytes = 0;
    const perTlv = enabledTlvs.map((tlv) => {
      const optionTotalBytes = (1 + tlv.lengthWords) * 4;
      runningBytes += optionTotalBytes;
      const pairKey = `${tlv.optionClass.toUpperCase()}:${tlv.optionType.toUpperCase()}`;
      const isSupportedByPeer = peer.supportedPairs
        .map((p) => p.toUpperCase())
        .includes(pairKey);

      let verdict: TlvVerdict = 'ACCEPTED';
      let rfcClause = 'RFC 8926 §3.5 — Option Class/Type recognized & processed by Egress NVE';

      if (runningBytes > 252 || runningBytes > peer.maxOptLenBytes) {
        verdict = 'DROP_OPT_LEN_OVERFLOW';
        rfcClause =
          runningBytes > 252
            ? 'RFC 8926 §3.4 — Exceeds 6-bit Opt Len ceiling (63 words = 252 bytes max)'
            : `Peer Hardware Limit — Exceeds ${peer.label} parser budget (${peer.maxOptLenBytes}B)`;
      } else if (!isSupportedByPeer && tlv.critical) {
        verdict = 'DROP_CRITICAL_UNKNOWN';
        rfcClause =
          'RFC 8926 §3.5 (MUST DROP) — Unrecognized TLV with Critical bit C=1 forces fail-closed packet discard';
      } else if (!isSupportedByPeer && !tlv.critical) {
        verdict = 'SKIPPED_OPTIONAL';
        rfcClause =
          'RFC 8926 §3.5 (IGNORE) — Unrecognized TLV with C=0; Egress NVE advances offset by 4 + (Len×4) bytes';
      }

      // Build exact 32-bit Option Header hex word:
      // Bits 0-15: Option Class | Bit 16: C | Bits 17-23: Type (7b) | Bits 24-26: R (000) | Bits 27-31: Length (5b)
      const classNum = parseInt(tlv.optionClass, 16) & 0xffff;
      const type7 = parseInt(tlv.optionType, 16) & 0x7f;
      const typeByte = (tlv.critical ? 0x80 : 0x00) | type7;
      const lenByte = tlv.lengthWords & 0x1f;
      const headerWordHex =
        classNum.toString(16).toUpperCase().padStart(4, '0') +
        typeByte.toString(16).toUpperCase().padStart(2, '0') +
        lenByte.toString(16).toUpperCase().padStart(2, '0');
      const paddedData = padHexToWords(tlv.dataHex, tlv.lengthWords);

      return {
        tlv,
        optionTotalBytes,
        isSupportedByPeer,
        verdict,
        rfcClause,
        headerWordHex,
        dataWordsHex: formatHexWords(paddedData),
        wireTypeHex: `0x${typeByte.toString(16).toUpperCase().padStart(2, '0')}`,
      };
    });

    const totalOptBytes = runningBytes;
    const optLenWords = totalOptBytes / 4;
    const anyCritical = enabledTlvs.some((t) => t.critical);
    const hasDrop = perTlv.some(
      (r) => r.verdict === 'DROP_CRITICAL_UNKNOWN' || r.verdict === 'DROP_OPT_LEN_OVERFLOW'
    );
    const hasSkipped = perTlv.some((r) => r.verdict === 'SKIPPED_OPTIONAL');

    // GENEVE Base Header Word 0 & Word 1 hex encoding (RFC 8926 §3.4)
    // Byte 0: Ver(2b=00) | OptLen(6b)
    // Byte 1: O(1b=0) | C(1b) | Rsvd(6b=000000)
    // Bytes 2-3: Protocol Type (16b)
    const byte0 = (optLenWords & 0x3f).toString(16).toUpperCase().padStart(2, '0');
    const byte1 = (anyCritical ? 0x40 : 0x00).toString(16).toUpperCase().padStart(2, '0');
    const proto4 = (parseInt(protoHex, 16) & 0xffff).toString(16).toUpperCase().padStart(4, '0');
    const baseWord0 = `${byte0} ${byte1} ${proto4.slice(0, 2)} ${proto4.slice(2, 4)}`;
    const vni6 = (vni & 0xffffff).toString(16).toUpperCase().padStart(6, '0');
    const baseWord1 = `${vni6.slice(0, 2)} ${vni6.slice(2, 4)} ${vni6.slice(4, 6)} 00`;

    return {
      perTlv,
      totalOptBytes,
      optLenWords,
      anyCritical,
      overallStatus: hasDrop
        ? ('FAIL_CLOSED_DROP' as const)
        : hasSkipped
          ? ('PASS_WITH_SKIPPED_TLV' as const)
          : ('PASS_FULL_NEGOTIATED' as const),
      baseWord0,
      baseWord1,
    };
  }, [enabledTlvs, peer, vni, protoHex]);

  const toggleTlvEnabled = (id: string) => {
    setTlvs((prev) =>
      prev.map((item) => (item.id === id ? { ...item, enabled: !item.enabled } : item))
    );
  };

  const toggleTlvCritical = (id: string) => {
    setTlvs((prev) =>
      prev.map((item) => (item.id === id ? { ...item, critical: !item.critical } : item))
    );
  };

  const removeCustomTlv = (id: string) => {
    setTlvs((prev) => prev.filter((item) => item.id !== id));
    if (selectedTlvId === id) {
      setSelectedTlvId(INITIAL_TLVS[0].id);
    }
  };

  const handleAddCustomTlv = (e: React.FormEvent) => {
    e.preventDefault();
    const normClass = /^0x[0-9a-fA-F]{1,4}$/.test(customClass.trim())
      ? `0x${parseInt(customClass.trim(), 16).toString(16).toUpperCase().padStart(4, '0')}`
      : '0x0108';
    const normType = /^0x[0-9a-fA-F]{1,2}$/.test(customType.trim())
      ? `0x${(parseInt(customType.trim(), 16) & 0x7f).toString(16).toUpperCase().padStart(2, '0')}`
      : '0x12';
    const clampedWords = Math.max(0, Math.min(31, Number(customWords) || 0));
    const newId = `tlv-custom-${Date.now()}`;
    const nextItem: GeneveNegotiationTlv = {
      id: newId,
      optionClass: normClass,
      optionType: normType,
      critical: customCritical,
      lengthWords: clampedWords,
      name: customName.trim() || `Custom TLV ${normClass}:${normType}`,
      vendorNamespace: `Custom Class (${normClass})`,
      dataHex: padHexToWords(customDataHex, clampedWords),
      securityPurpose: 'Operator-injected RFC 8926 §3.5 variable option for SOC tunnel negotiation testing.',
      enabled: true,
    };
    setTlvs((prev) => [...prev, nextItem]);
    setSelectedTlvId(newId);
  };

  const handleExportNegotiationJson = () => {
    const exportedAt = new Date().toISOString();
    const payload = {
      schema: 'aegiscore-geneve-rfc8926-tlv-negotiation/1.0',
      exported_at_utc: exportedAt,
      rfc_reference: 'IETF RFC 8926 §3.4 & §3.5',
      vni,
      protocol_type: protoHex,
      egress_peer_profile: {
        id: peer.id,
        label: peer.label,
        max_opt_len_bytes: peer.maxOptLenBytes,
        supported_class_types: peer.supportedPairs,
      },
      geneve_base_header: {
        ver: 0,
        opt_len_words: negotiationResult.optLenWords,
        opt_len_bytes: negotiationResult.totalOptBytes,
        oam_flag: 0,
        critical_options_present_flag: negotiationResult.anyCritical ? 1 : 0,
        word0_hex: negotiationResult.baseWord0,
        word1_hex: negotiationResult.baseWord1,
      },
      overall_negotiation_verdict: negotiationResult.overallStatus,
      evaluated_tlvs: negotiationResult.perTlv.map((item) => ({
        name: item.tlv.name,
        option_class: item.tlv.optionClass,
        type_7bit: item.tlv.optionType,
        wire_type_with_c_bit: item.wireTypeHex,
        critical_bit: item.tlv.critical ? 1 : 0,
        length_words: item.tlv.lengthWords,
        total_bytes: item.optionTotalBytes,
        header_word_hex: item.headerWordHex,
        data_words_hex: item.dataWordsHex,
        verdict: item.verdict,
        rfc_clause: item.rfcClause,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_geneve_tlv_negotiation_${peer.id}_${exportedAt.slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportNotice(`Exported ${a.download}`);
    setTimeout(() => setExportNotice(null), 3200);
  };

  const selectedEvaluated =
    negotiationResult.perTlv.find((item) => item.tlv.id === selectedTlvId) ||
    negotiationResult.perTlv[0] ||
    null;

  return (
    <section
      aria-label="Interactive GENEVE RFC 8926 Option-TLV Negotiation Inspector"
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-purple-400 font-semibold">
            <SlidersHorizontal className="w-4 h-4 shrink-0" />
            <span>IETF RFC 8926 §3.4 &amp; §3.5 · Variable-Length Option Metadata Engine</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100">
            Interactive GENEVE Option-TLV Negotiation Inspector
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Test how an Egress NVE / Tunnel Endpoint negotiates variable-length GENEVE TLV options (Option Class, Critical <code className="text-slate-200">C</code> bit, 7-bit Type, and 4-byte aligned Length) under strict <strong className="text-slate-200">RFC 8926</strong> fail-closed rules, and inspect live 32-bit wire hex words.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportNegotiationJson}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-purple-950/70 hover:bg-purple-900/80 border border-purple-700/80 text-purple-200 text-xs font-mono font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer"
        >
          <Download className="w-3.5 h-3.5 text-purple-300 shrink-0" />
          <span>{exportNotice ? 'JSON Exported' : 'Export TLV Manifest (JSON)'}</span>
        </button>
      </div>

      {/* Peer Profile & Tunnel Parameters Bar */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-2 text-slate-400">
            <span>Egress NVE Peer Profile:</span>
            <select
              aria-label="Select Egress NVE peer capability profile"
              value={peerId}
              onChange={(e) => setPeerId(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-100 font-semibold focus:outline-none focus:border-purple-500 cursor-pointer"
            >
              {EGRESS_PEER_PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>

          <label className="inline-flex items-center gap-1.5 text-slate-400">
            <span>VNI:</span>
            <input
              type="number"
              min={0}
              max={16777215}
              value={vni}
              onChange={(e) =>
                setVni(Math.max(0, Math.min(16777215, Number(e.target.value) || 0)))
              }
              aria-label="GENEVE 24-bit VNI"
              className="w-24 bg-slate-900 border border-slate-700 rounded-md px-2 py-1 text-cyan-300 font-semibold tabular-nums focus:outline-none focus:border-cyan-500"
            />
          </label>

          <label className="inline-flex items-center gap-1.5 text-slate-400">
            <span>EtherType:</span>
            <select
              value={protoHex}
              onChange={(e) => setProtoHex(e.target.value as '0x6558' | '0x0800' | '0x86DD')}
              aria-label="GENEVE encapsulated Protocol Type"
              className="bg-slate-900 border border-slate-700 rounded-md px-2 py-1 text-purple-300 font-semibold focus:outline-none focus:border-purple-500 cursor-pointer"
            >
              <option value="0x6558">0x6558 (TEB L2)</option>
              <option value="0x0800">0x0800 (IPv4 L3)</option>
              <option value="0x86DD">0x86DD (IPv6 L3)</option>
            </select>
          </label>
        </div>

        {/* Live Negotiation Verdict Summary */}
        <div className="flex items-center gap-2 tabular-nums">
          {negotiationResult.overallStatus === 'PASS_FULL_NEGOTIATED' && (
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-bold">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>NEGOTIATED · FULL TLV ENFORCEMENT</span>
            </span>
          )}
          {negotiationResult.overallStatus === 'PASS_WITH_SKIPPED_TLV' && (
            <span className="inline-flex items-center gap-1.5 text-amber-300 font-bold">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>PASS · NON-CRITICAL TLV SKIPPED (C=0)</span>
            </span>
          )}
          {negotiationResult.overallStatus === 'FAIL_CLOSED_DROP' && (
            <span className="inline-flex items-center gap-1.5 text-rose-400 font-bold">
              <XCircle className="w-4 h-4 shrink-0" />
              <span>FAIL-CLOSED DROP · RFC 8926 §3.5</span>
            </span>
          )}
        </div>
      </div>

      {/* Peer Capabilities Context Line */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
        <span>
          Peer Silicon: <strong className="text-slate-200">{peer.platform}</strong> · Max Parser Budget:{' '}
          <strong className="text-cyan-300">{peer.maxOptLenBytes}B</strong> · Active Opt Len:{' '}
          <strong
            className={
              negotiationResult.totalOptBytes > peer.maxOptLenBytes
                ? 'text-rose-400'
                : 'text-emerald-400'
            }
          >
            {negotiationResult.totalOptBytes}B ({negotiationResult.optLenWords}×4B words)
          </strong>
        </span>
        <span>Supported TLVs: {peer.supportedPairs.join(' · ')}</span>
      </div>

      {/* Main Split: TLV Negotiation Table + Wire Hex Dump & Custom Composer */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 7 cols: Active & Available TLV Negotiation Matrix */}
        <div className="xl:col-span-7 space-y-4">
          <div className="overflow-x-auto rounded-xl bg-slate-950 border border-slate-800">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] text-slate-500">
                  <th className="py-2.5 px-3">Active</th>
                  <th className="py-2.5 px-3">Option Class : Type</th>
                  <th className="py-2.5 px-3">Metadata Payload</th>
                  <th className="py-2.5 px-3 text-center">C-Bit</th>
                  <th className="py-2.5 px-3 text-right">Size</th>
                  <th className="py-2.5 px-3">Egress Peer Verdict</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {tlvs.map((tlv) => {
                  const evaluated = negotiationResult.perTlv.find((e) => e.tlv.id === tlv.id);
                  const isCustom = tlv.id.startsWith('tlv-custom-');
                  const isSelected = selectedTlvId === tlv.id;
                  const totalBytes = (1 + tlv.lengthWords) * 4;

                  return (
                    <tr
                      key={tlv.id}
                      onClick={() => setSelectedTlvId(tlv.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-slate-900' : 'hover:bg-slate-900/50'
                      } ${!tlv.enabled ? 'opacity-55' : ''}`}
                    >
                      <td className="py-2.5 px-3">
                        <input
                          type="checkbox"
                          checked={tlv.enabled}
                          onChange={() => toggleTlvEnabled(tlv.id)}
                          onClick={(e) => e.stopPropagation()}
                          aria-label={`Enable ${tlv.name}`}
                          className="accent-purple-400 cursor-pointer"
                        />
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap tabular-nums">
                        <div className="text-purple-300 font-semibold">
                          {tlv.optionClass}:{tlv.optionType}
                        </div>
                        <div className="text-[10px] text-slate-500">{tlv.vendorNamespace}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-sans text-xs font-semibold text-slate-100 flex items-center gap-1.5">
                          <span>{tlv.name}</span>
                          {isCustom && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                removeCustomTlv(tlv.id);
                              }}
                              aria-label={`Remove ${tlv.name}`}
                              className="text-slate-500 hover:text-rose-400 cursor-pointer"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                        <div className="text-[10px] text-slate-400 truncate max-w-[230px]">
                          {tlv.securityPurpose}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-center">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleTlvCritical(tlv.id);
                          }}
                          className={`px-2 py-0.5 rounded border text-[10px] font-bold cursor-pointer whitespace-nowrap ${
                            tlv.critical
                              ? 'bg-rose-950/70 border-rose-700 text-rose-300'
                              : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                          }`}
                          title="Toggle RFC 8926 §3.5 Critical bit (MSB of Type field)"
                        >
                          C={tlv.critical ? '1' : '0'}
                        </button>
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums whitespace-nowrap text-slate-300">
                        <div>{totalBytes}B</div>
                        <div className="text-[10px] text-slate-500">Len={tlv.lengthWords}</div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        {!tlv.enabled ? (
                          <span className="text-slate-500 text-[11px]">Disabled</span>
                        ) : evaluated?.verdict === 'ACCEPTED' ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold text-[11px]">
                            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                            <span>Accepted</span>
                          </span>
                        ) : evaluated?.verdict === 'SKIPPED_OPTIONAL' ? (
                          <span className="inline-flex items-center gap-1 text-amber-300 font-semibold text-[11px]">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>Skip (C=0)</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-400 font-bold text-[11px]">
                            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {evaluated?.verdict === 'DROP_OPT_LEN_OVERFLOW'
                                ? 'Drop (OptLen)'
                                : 'Drop (C=1)'}
                            </span>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Custom TLV Option Composer */}
          <form
            onSubmit={handleAddCustomTlv}
            className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 font-mono text-xs"
          >
            <div className="flex items-center justify-between gap-2 text-slate-200 font-semibold">
              <span className="inline-flex items-center gap-1.5">
                <Plus className="w-3.5 h-3.5 text-purple-400" />
                <span>Inject Custom RFC 8926 §3.5 TLV Option</span>
              </span>
              <span className="text-[10px] text-slate-500">4-Byte Aligned · Max 31 Words (124B Data)</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-6 gap-2">
              <label className="space-y-1">
                <span className="text-[10px] text-slate-400 block">Class (16b)</span>
                <input
                  type="text"
                  value={customClass}
                  onChange={(e) => setCustomClass(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-purple-300"
                  placeholder="0x0108"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[10px] text-slate-400 block">Type (7b)</span>
                <input
                  type="text"
                  value={customType}
                  onChange={(e) => setCustomType(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-cyan-300"
                  placeholder="0x12"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[10px] text-slate-400 block">Len (4B words)</span>
                <input
                  type="number"
                  min={0}
                  max={16}
                  value={customWords}
                  onChange={(e) => setCustomWords(Number(e.target.value))}
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100 tabular-nums"
                />
              </label>
              <label className="space-y-1 col-span-2">
                <span className="text-[10px] text-slate-400 block">Label &amp; Hex Data</span>
                <input
                  type="text"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 font-sans"
                  placeholder="Option Name"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[10px] text-slate-400 block">Data Hex</span>
                <input
                  type="text"
                  value={customDataHex}
                  onChange={(e) => setCustomDataHex(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-amber-300"
                  placeholder="DEADBEEF"
                />
              </label>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <label className="inline-flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={customCritical}
                  onChange={(e) => setCustomCritical(e.target.checked)}
                  className="accent-rose-400"
                />
                <span>Mark Critical (C=1 · Enforce fail-closed drop if Egress NVE lacks support)</span>
              </label>
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Append TLV</span>
              </button>
            </div>
          </form>
        </div>

        {/* Right 5 cols: Live 32-Bit Wire Hex Dump & RFC Clause Inspector */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4 font-mono text-xs">
          <div className="space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="font-bold text-slate-100 inline-flex items-center gap-1.5">
                <Code2 className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Live GENEVE Wire Hex Dump (32-Bit Words)</span>
              </span>
              <span className="text-[10px] text-slate-400 tabular-nums">
                {8 + negotiationResult.totalOptBytes}B Total Hdr
              </span>
            </div>

            <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1.5 text-[11px] tabular-nums overflow-x-auto">
              <div className="text-slate-500 text-[10px] pb-1 border-b border-slate-800 flex justify-between">
                <span>OFFSET  HEX BYTES (32-BIT WORD)</span>
                <span>DECODED FIELD</span>
              </div>
              <div className="flex justify-between gap-2 text-purple-300">
                <span>0x0000  {negotiationResult.baseWord0}</span>
                <span className="text-slate-400">
                  Ver=0 OptLen={negotiationResult.optLenWords} C={negotiationResult.anyCritical ? 1 : 0} {protoHex}
                </span>
              </div>
              <div className="flex justify-between gap-2 text-cyan-300">
                <span>0x0004  {negotiationResult.baseWord1}</span>
                <span className="text-slate-400">VNI={vni} · Rsvd=0x00</span>
              </div>

              {negotiationResult.perTlv.map((item, idx) => {
                const offsetBase =
                  8 +
                  negotiationResult.perTlv
                    .slice(0, idx)
                    .reduce((sum, prev) => sum + prev.optionTotalBytes, 0);
                const hdrFormatted = formatHexWords(item.headerWordHex)[0];
                const isFocused = selectedEvaluated?.tlv.id === item.tlv.id;

                return (
                  <div
                    key={item.tlv.id}
                    onClick={() => setSelectedTlvId(item.tlv.id)}
                    className={`pt-1.5 mt-1 border-t border-slate-800/80 rounded px-1 -mx-1 cursor-pointer ${
                      isFocused ? 'bg-slate-800/60' : ''
                    }`}
                  >
                    <div className="flex justify-between gap-2 text-amber-300">
                      <span>
                        0x{offsetBase.toString(16).toUpperCase().padStart(4, '0')}  {hdrFormatted}
                      </span>
                      <span className="text-slate-400 truncate">
                        TLV#{idx + 1} {item.tlv.optionClass} T={item.wireTypeHex} L={item.tlv.lengthWords}
                      </span>
                    </div>
                    {item.dataWordsHex.map((dw, wIdx) => (
                      <div key={wIdx} className="flex justify-between gap-2 text-slate-300">
                        <span>
                          0x{(offsetBase + (wIdx + 1) * 4).toString(16).toUpperCase().padStart(4, '0')}  {dw}
                        </span>
                        <span className="text-slate-500">Data Word {wIdx}</span>
                      </div>
                    ))}
                  </div>
                );
              })}

              {negotiationResult.perTlv.length === 0 && (
                <div className="pt-2 text-slate-500 italic">
                  No active TLV options (Opt Len = 0 · 8-byte base GENEVE header only).
                </div>
              )}
            </div>

            {/* Selected TLV RFC Clause Detail */}
            {selectedEvaluated && (
              <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-bold text-slate-100">{selectedEvaluated.tlv.name}</span>
                  <span className="text-purple-300">
                    Wire Type: {selectedEvaluated.wireTypeHex}
                  </span>
                </div>
                <p className="font-sans text-xs text-slate-300 leading-relaxed">
                  {selectedEvaluated.rfcClause}
                </p>
              </div>
            )}
          </div>

          <div className="pt-2 border-t border-slate-800 text-[11px] font-sans text-slate-400 leading-relaxed">
            <strong className="text-slate-200">Peer Note ({peer.label}):</strong> {peer.notes}
          </div>
        </div>
      </div>
    </section>
  );
};
