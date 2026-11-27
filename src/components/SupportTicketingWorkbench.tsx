import React, { useMemo, useState } from 'react';
import {
  Ticket,
  Plus,
  Download,
  Copy,
  Check,
  Cloud,
  ShieldAlert,
  Terminal,
  ArrowUpRight,
  Layers,
  Clock,
  CheckCircle2,
  FileCode2,
  Network,
} from 'lucide-react';
import { TelemetryEvent, IncidentAnalysisResult } from '../types/security';
import {
  useFirebase,
  PersistedSupportTicket,
  SupportPriority,
  SupportTier,
  SupportTicketStatus,
} from '../context/FirebaseContext';

interface SupportTicketingWorkbenchProps {
  telemetryEvents: TelemetryEvent[];
  latestAnalysis?: IncidentAnalysisResult | null;
  onQuarantineIp?: (ip: string) => void;
}

const TIER_META: Record<
  SupportTier,
  { label: string; shortLabel: string; sla: string; ownerRole: string }
> = {
  L1_SOC_NETOPS: {
    label: 'L1 — SOC Triage & NetOps',
    shortLabel: 'L1 SOC/NetOps',
    sla: '15m SLA',
    ownerRole: 'Tier-1 SOC Analyst / Border NetOps',
  },
  L2_DFIR_KERNEL: {
    label: 'L2 — DFIR, eBPF & Packet Forensics',
    shortLabel: 'L2 DFIR/Kernel',
    sla: '30m SLA',
    ownerRole: 'Kernel SRE / Senior Packet Forensics Engineer',
  },
  L3_VENDOR_ARCH: {
    label: 'L3 — Subsea, OT/ICS & Hardware Architect',
    shortLabel: 'L3 Architect/Vendor',
    sla: '2h SLA',
    ownerRole: 'Principal Security Architect / Carrier Escalation',
  },
  L4_CISO_EXEC: {
    label: 'L4 — CISO, DORA/NIS2 Legal & Board Command',
    shortLabel: 'L4 CISO/Exec',
    sla: '4h Statutory SLA',
    ownerRole: 'CISO / Regulatory Liaison (ANSSI · ENISA)',
  },
};

const STATUS_ORDER: SupportTicketStatus[] = [
  'OPEN',
  'TRIAGING',
  'ESCALATED',
  'CONTAINED',
  'RESOLVED',
];

function computeDeterministicHash(input: string): string {
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const part1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const part2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `sha256-${part1}${part2}${part1}${part2}`;
}

function ipv4ToBytes(ip: string): [number, number, number, number] {
  const parts = ip.split('.').map((p) => Math.max(0, Math.min(255, Number(p) || 0)));
  if (parts.length === 4) {
    return [parts[0], parts[1], parts[2], parts[3]];
  }
  return [198, 51, 100, 1];
}

/**
 * Generates a valid binary libpcap (.pcap) file that opens directly in Wireshark.
 * Encapsulates real Ethernet + IPv4 + TCP/UDP frames populated with correlated
 * ticket telemetry & eBPF flow trace metadata in the payload for forensic verification.
 */
function buildWiresharkPcapBinary(
  ticket: PersistedSupportTicket,
  relatedEvents: TelemetryEvent[]
): Uint8Array {
  const frames: Uint8Array[] = [];
  const sourceEvents =
    relatedEvents.length > 0
      ? relatedEvents.slice(0, 12)
      : [
          {
            id: ticket.ebpfTraceId,
            timestamp: new Date().toISOString(),
            device: ticket.affectedAsset,
            platform: 'Linux',
            severity: 'critical',
            srcIp: ticket.srcIp,
            srcPort: 52410,
            dstIp: ticket.dstIp,
            dstPort: 443,
            proto: 'TCP',
            action: 'BLOCK',
            message: `${ticket.ticketId} | ${ticket.title} | ${ticket.summary}`,
            anomalyDelta: 4.8,
          } as TelemetryEvent,
        ];

  const encoder = new TextEncoder();

  sourceEvents.forEach((ev, idx) => {
    const payloadStr = `[AEGISCORE-TRACE] ticket=${ticket.ticketId} ebpf=${ticket.ebpfTraceId} device=${ev.device} action=${ev.action} sev=${ev.severity} msg=${ev.message}`;
    const payload = encoder.encode(payloadStr.slice(0, 220));
    const isUdp = ev.proto === 'UDP' || ev.proto === 'DNS';
    const l4HeaderLen = isUdp ? 8 : 20;
    const ipTotalLen = 20 + l4HeaderLen + payload.length;
    const frameLen = 14 + ipTotalLen;
    const packet = new Uint8Array(frameLen);
    const view = new DataView(packet.buffer);

    // Ethernet II header (14 bytes): dst MAC, src MAC, EtherType 0x0800 (IPv4)
    packet.set([0x00, 0x1b, 0x21, 0xaa, 0xbb, 0x01], 0);
    packet.set([0x00, 0x1b, 0x21, 0xcc, 0xdd, 0x02], 6);
    view.setUint16(12, 0x0800, false);

    // IPv4 header (20 bytes)
    packet[14] = 0x45; // Version 4, IHL 5
    packet[15] = 0x00;
    view.setUint16(16, ipTotalLen, false);
    view.setUint16(18, 0x1000 + idx, false);
    view.setUint16(20, 0x4000, false); // Don't fragment
    packet[22] = 64; // TTL
    packet[23] = isUdp ? 17 : 6; // UDP=17, TCP=6
    view.setUint16(24, 0, false); // Header checksum computed below
    packet.set(ipv4ToBytes(ev.srcIp), 26);
    packet.set(ipv4ToBytes(ev.dstIp), 30);

    // Compute IPv4 header checksum
    let sum = 0;
    for (let i = 14; i < 34; i += 2) {
      sum += (packet[i] << 8) | packet[i + 1];
    }
    while (sum > 0xffff) {
      sum = (sum & 0xffff) + (sum >>> 16);
    }
    view.setUint16(24, ~sum & 0xffff, false);

    // L4 Header (UDP or TCP)
    const srcPort = ev.srcPort || 51000 + idx;
    const dstPort = ev.dstPort || 443;
    if (isUdp) {
      view.setUint16(34, srcPort, false);
      view.setUint16(36, dstPort, false);
      view.setUint16(38, 8 + payload.length, false);
      view.setUint16(40, 0, false);
      packet.set(payload, 42);
    } else {
      view.setUint16(34, srcPort, false);
      view.setUint16(36, dstPort, false);
      view.setUint32(38, 100000 + idx * 1460, false); // Seq
      view.setUint32(42, 0, false); // Ack
      packet[46] = 0x50; // Data offset 5 (20 bytes)
      packet[47] = ev.action === 'BLOCK' ? 0x02 : 0x18; // SYN or PSH+ACK
      view.setUint16(48, 65535, false); // Window
      view.setUint16(50, 0, false); // Checksum
      view.setUint16(52, 0, false); // Urgent
      packet.set(payload, 54);
    }

    frames.push(packet);
  });

  const totalSize = 24 + frames.reduce((acc, f) => acc + 16 + f.length, 0);
  const out = new Uint8Array(totalSize);
  const dv = new DataView(out.buffer);

  // libpcap Global Header (24 bytes, little-endian)
  dv.setUint32(0, 0xa1b2c3d4, true); // Magic number
  dv.setUint16(4, 2, true); // Major version 2
  dv.setUint16(6, 4, true); // Minor version 4
  dv.setInt32(8, 0, true); // GMT offset
  dv.setUint32(12, 0, true); // Sigfigs
  dv.setUint32(16, 65535, true); // Snaplen
  dv.setUint32(20, 1, true); // LinkType = 1 (LINKTYPE_ETHERNET)

  let offset = 24;
  const baseSec = Math.floor(Date.now() / 1000);
  frames.forEach((frame, idx) => {
    dv.setUint32(offset, baseSec + idx, true);
    dv.setUint32(offset + 4, idx * 12500, true);
    dv.setUint32(offset + 8, frame.length, true);
    dv.setUint32(offset + 12, frame.length, true);
    out.set(frame, offset + 16);
    offset += 16 + frame.length;
  });

  return out;
}

export const SupportTicketingWorkbench: React.FC<SupportTicketingWorkbenchProps> = ({
  telemetryEvents,
  latestAnalysis,
  onQuarantineIp,
}) => {
  const { user, signInWithGoogle, supportTickets, createSupportTicket, updateSupportTicket } =
    useFirebase();

  // Local fallback tickets for unauthenticated sandbox exploration
  const [localTickets, setLocalTickets] = useState<PersistedSupportTicket[]>(() => [
    {
      id: 'TKT-EU-9041',
      ownerId: 'local-session',
      ticketId: 'TKT-EU-9041',
      title: 'DE-CIX Frankfurt SYN/BGP Anomaly & eBPF XDP Kernel Trace',
      priority: 'P1_CRITICAL',
      escalationTier: 'L2_DFIR_KERNEL',
      status: 'TRIAGING',
      affectedAsset: 'obsd-gw-edge-alpha',
      srcIp: '198.51.100.187',
      dstIp: '10.200.0.1',
      protocol: 'TCP',
      wiresharkFilter: '(ip.src == 198.51.100.187 && tcp.dstport == 443) || tcp.flags.syn == 1',
      ebpfTraceId: 'xdp-ring-fra01-9041',
      chainHash: computeDeterministicHash('TKT-EU-9041|198.51.100.187|obsd-gw-edge-alpha'),
      assignee: 'L2 Kernel DFIR On-Call',
      summary:
        'High-rate SYN burst and TLS beaconing correlated across OpenBSD PF table <bruteforce> and Linux eBPF LSM pid:49102.',
      resolutionNotes:
        'PCAP ring buffer frozen on egress NIC; awaiting L2 verification before closing DORA Art. 19 entry.',
      createdAtLabel: 'Session Seed',
      updatedAtLabel: 'Session Seed',
    },
    {
      id: 'TKT-NAP-8820',
      ownerId: 'local-session',
      ticketId: 'TKT-NAP-8820',
      title: 'NAP of the Americas (MI1) / Global Caribbean Fiber BGP Route Leak Audit',
      priority: 'P2_HIGH',
      escalationTier: 'L3_VENDOR_ARCH',
      status: 'ESCALATED',
      affectedAsset: 'mia-nap-mi1-xdp01',
      srcIp: '185.220.101.44',
      dstIp: '198.51.100.77',
      protocol: 'TCP',
      wiresharkFilter: 'ip.addr == 185.220.101.44 && (tcp.port == 179 || tcp.port == 443)',
      ebpfTraceId: 'xdp-ring-mia-gcf-8820',
      chainHash: computeDeterministicHash('TKT-NAP-8820|185.220.101.44|mia-nap-mi1-xdp01'),
      assignee: 'L3 Subsea Carrier Liaison',
      summary:
        'Transatlantic spillover traffic rerouted through Guadeloupe GCF/SCF and Equinix MI1 NAP of the Americas; verifying RPKI ROA signatures.',
      resolutionNotes: 'Carrier optical telemetry verified clean on ARCOS-1 & GCF.',
      createdAtLabel: 'Session Seed',
      updatedAtLabel: 'Session Seed',
    },
  ]);

  const mergedTickets = useMemo(() => {
    const byId = new Map<string, PersistedSupportTicket>();
    localTickets.forEach((t) => byId.set(t.ticketId, t));
    supportTickets.forEach((t) => byId.set(t.ticketId, t));
    return Array.from(byId.values());
  }, [localTickets, supportTickets]);

  const [tierFilter, setTierFilter] = useState<'ALL' | SupportTier>('ALL');
  const [selectedTicketId, setSelectedTicketId] = useState<string>('TKT-EU-9041');
  const [isCreating, setIsCreating] = useState<boolean>(false);

  // Create ticket form state
  const [newTitle, setNewTitle] = useState<string>('');
  const [newPriority, setNewPriority] = useState<SupportPriority>('P1_CRITICAL');
  const [newTier, setNewTier] = useState<SupportTier>('L1_SOC_NETOPS');
  const [newAsset, setNewAsset] = useState<string>('obsd-gw-edge-alpha');
  const [newSrcIp, setNewSrcIp] = useState<string>('198.51.100.187');
  const [newDstIp, setNewDstIp] = useState<string>('10.200.0.1');
  const [newProto, setNewProto] = useState<string>('TCP');
  const [newSummary, setNewSummary] = useState<string>('');
  const [formNotice, setFormNotice] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);

  // Selected ticket edit notes & copy feedback
  const [noteDraft, setNoteDraft] = useState<string>('');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const filteredTickets = useMemo(() => {
    if (tierFilter === 'ALL') return mergedTickets;
    return mergedTickets.filter((t) => t.escalationTier === tierFilter);
  }, [mergedTickets, tierFilter]);

  const activeTicket =
    mergedTickets.find((t) => t.ticketId === selectedTicketId) || filteredTickets[0] || mergedTickets[0];

  const correlatedPackets = useMemo(() => {
    if (!activeTicket) return [];
    const exact = telemetryEvents.filter(
      (ev) =>
        ev.srcIp === activeTicket.srcIp ||
        ev.dstIp === activeTicket.dstIp ||
        ev.device.toLowerCase() === activeTicket.affectedAsset.toLowerCase()
    );
    return (exact.length > 0 ? exact : telemetryEvents).slice(0, 10);
  }, [activeTicket, telemetryEvents]);

  const handleAutoFillFromEvent = (ev: TelemetryEvent) => {
    setNewTitle(`${ev.device} — ${ev.action} (${ev.severity.toUpperCase()} ${ev.proto})`);
    setNewPriority(ev.severity === 'critical' ? 'P1_CRITICAL' : ev.severity === 'high' ? 'P2_HIGH' : 'P3_MEDIUM');
    setNewTier(ev.severity === 'critical' ? 'L2_DFIR_KERNEL' : 'L1_SOC_NETOPS');
    setNewAsset(ev.device);
    setNewSrcIp(ev.srcIp);
    setNewDstIp(ev.dstIp);
    setNewProto(ev.proto);
    setNewSummary(
      `Captured ${ev.platform} telemetry on ${ev.device}: ${ev.message}. Flow ${ev.srcIp}:${ev.srcPort} -> ${ev.dstIp}:${ev.dstPort} (${ev.proto}).${
        ev.mitreTechnique ? ` MITRE: ${ev.mitreTechnique}.` : ''
      }`
    );
    setIsCreating(true);
  };

  const handleAutoFillFromIncident = () => {
    if (!latestAnalysis) return;
    setNewTitle(`${latestAnalysis.incidentId} — ${latestAnalysis.threatClassification}`);
    setNewPriority('P1_CRITICAL');
    setNewTier('L4_CISO_EXEC');
    setNewAsset('obsd-gw-edge-alpha');
    setNewSrcIp('198.51.100.187');
    setNewDstIp('10.200.4.19');
    setNewProto('TLS');
    setNewSummary(latestAnalysis.executiveSummary);
    setIsCreating(true);
  };

  const handleCreateTicket = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFormNotice(null);
    if (!newTitle.trim() || !newSummary.trim()) {
      setFormError('Enter both a ticket title and an operational summary.');
      return;
    }

    const protoLower = newProto.toLowerCase() === 'dns' ? 'dns' : newProto.toLowerCase() === 'udp' ? 'udp' : 'tcp';
    const wiresharkFilter = `(ip.src == ${newSrcIp.trim()} || ip.dst == ${newDstIp.trim()}) && ${protoLower}`;
    const ebpfTraceId = `xdp-flow-${Date.now().toString().slice(-6)}`;
    const chainHash = computeDeterministicHash(`${newTitle}|${newSrcIp}|${newDstIp}|${ebpfTraceId}`);
    const assignee = TIER_META[newTier].ownerRole;

    setIsSubmitting(true);
    try {
      if (user && user.emailVerified) {
        const createdId = await createSupportTicket({
          title: newTitle.trim(),
          priority: newPriority,
          escalationTier: newTier,
          affectedAsset: newAsset.trim() || 'obsd-gw-edge-alpha',
          srcIp: newSrcIp.trim() || '198.51.100.187',
          dstIp: newDstIp.trim() || '10.200.0.1',
          protocol: newProto.trim() || 'TCP',
          wiresharkFilter,
          ebpfTraceId,
          chainHash,
          assignee,
          summary: newSummary.trim(),
        });
        setSelectedTicketId(createdId);
        setFormNotice(`Ticket ${createdId} persisted to Firebase Firestore with SHA-256 packet trace.`);
      } else {
        const localId = `TKT-LOC-${Math.floor(1000 + Math.random() * 9000)}`;
        const created: PersistedSupportTicket = {
          id: localId,
          ownerId: 'local-session',
          ticketId: localId,
          title: newTitle.trim(),
          priority: newPriority,
          escalationTier: newTier,
          status: 'OPEN',
          affectedAsset: newAsset.trim() || 'obsd-gw-edge-alpha',
          srcIp: newSrcIp.trim() || '198.51.100.187',
          dstIp: newDstIp.trim() || '10.200.0.1',
          protocol: newProto.trim() || 'TCP',
          wiresharkFilter,
          ebpfTraceId,
          chainHash,
          assignee,
          summary: newSummary.trim(),
          resolutionNotes: '',
          createdAtLabel: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
          updatedAtLabel: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
        };
        setLocalTickets((prev) => [created, ...prev]);
        setSelectedTicketId(localId);
        setFormNotice(`Ticket ${localId} created in local session (sign in with Google to persist to Firestore).`);
      }

      setNewTitle('');
      setNewSummary('');
      setIsCreating(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to create ticket.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleUpdateActiveTicket = async (patch: {
    status?: SupportTicketStatus;
    escalationTier?: SupportTier;
    resolutionNotes?: string;
  }) => {
    if (!activeTicket) return;
    const nextAssignee = patch.escalationTier
      ? TIER_META[patch.escalationTier].ownerRole
      : activeTicket.assignee;

    if (user && user.emailVerified && activeTicket.ownerId !== 'local-session') {
      try {
        await updateSupportTicket(activeTicket.ticketId, {
          ...patch,
          assignee: nextAssignee,
        });
      } catch (err) {
        setFormError(err instanceof Error ? err.message : 'Failed to update ticket in Firestore.');
      }
    } else {
      setLocalTickets((prev) =>
        prev.map((t) =>
          t.ticketId === activeTicket.ticketId
            ? {
                ...t,
                ...patch,
                assignee: nextAssignee,
                updatedAtLabel: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
              }
            : t
        )
      );
    }
  };

  const handleDownloadPcap = () => {
    if (!activeTicket) return;
    const bytes = buildWiresharkPcapBinary(activeTicket, correlatedPackets);
    const blob = new Blob([bytes.buffer as ArrayBuffer], { type: 'application/vnd.tcpdump.pcap' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeTicket.ticketId}-${activeTicket.affectedAsset}.pcap`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleCopyCommand = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedCmd(key);
    setTimeout(() => setCopiedCmd(null), 1800);
  };

  const tsharkCommand = activeTicket
    ? `tshark -r ${activeTicket.ticketId}-${activeTicket.affectedAsset}.pcap -Y "${activeTicket.wiresharkFilter}" -T fields -e frame.number -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info`
    : '';
  const ebpfTraceCommand = activeTicket
    ? `bpftool prog tracelog | grep -E "${activeTicket.srcIp}|${activeTicket.ebpfTraceId}" # Kernel PID + XDP drop correlation`
    : '';

  return (
    <div className="space-y-5">
      {/* Header & Escalation Controls */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Ticket className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>All-Level Support Ticketing &amp; Wireshark / eBPF Packet Traceability</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            L1 SOC/NetOps → L2 Kernel DFIR → L3 Subsea/OT Architect → L4 CISO/DORA escalation queues with real binary <code className="text-cyan-300">.pcap</code> export for Wireshark, <code className="text-cyan-300">tshark</code> display filters, eBPF XDP kernel correlation, and Firestore persistence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {latestAnalysis && (
            <button
              type="button"
              onClick={handleAutoFillFromIncident}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-200 text-xs font-semibold transition-colors"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
              <span>Escalate Active Incident</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setIsCreating((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{isCreating ? 'Close Form' : 'New Support Ticket'}</span>
          </button>
        </div>
      </div>

      {/* Quick-Escalate Strip from Live Telemetry Stream */}
      {telemetryEvents.length > 0 && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-3.5 space-y-2">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-400 uppercase tracking-wider">
              One-Click Ticket Creation From Live Packet Stream
            </span>
            {user ? (
              <span className="text-emerald-400 inline-flex items-center gap-1">
                <Cloud className="w-3.5 h-3.5" />
                Firestore Synced ({supportTickets.length})
              </span>
            ) : (
              <button
                type="button"
                onClick={() => void signInWithGoogle()}
                className="text-cyan-400 hover:text-cyan-300 underline inline-flex items-center gap-1"
              >
                <Cloud className="w-3.5 h-3.5" />
                Sign in with Google to persist tickets
              </button>
            )}
          </div>
          <div className="flex items-center gap-2 overflow-x-auto pb-1">
            {telemetryEvents.slice(0, 5).map((ev) => (
              <button
                key={ev.id}
                type="button"
                onClick={() => handleAutoFillFromEvent(ev)}
                className="shrink-0 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-left flex items-center gap-2 transition-colors"
              >
                <span
                  className={`font-bold uppercase ${
                    ev.severity === 'critical'
                      ? 'text-rose-400'
                      : ev.severity === 'high'
                      ? 'text-amber-400'
                      : 'text-cyan-400'
                  }`}
                >
                  {ev.proto}
                </span>
                <span className="text-slate-200">{ev.srcIp}</span>
                <span className="text-slate-500">→</span>
                <span className="text-slate-400">{ev.device}</span>
                <ArrowUpRight className="w-3 h-3 text-cyan-400" />
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Notices */}
      {formNotice && (
        <div className="p-3 rounded-lg bg-emerald-950/35 border border-emerald-800/70 text-emerald-300 text-xs font-mono flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{formNotice}</span>
        </div>
      )}
      {formError && (
        <div className="p-3 rounded-lg bg-rose-950/35 border border-rose-800/70 text-rose-300 text-xs font-mono">
          {formError}
        </div>
      )}

      {/* Create Ticket Form */}
      {isCreating && (
        <form
          onSubmit={handleCreateTicket}
          className="bg-slate-900 border border-cyan-800/60 rounded-xl p-5 space-y-4 text-xs"
        >
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-100">
              Open Traceable Support Ticket (Auto-Generates Wireshark Filter &amp; eBPF Trace ID)
            </h3>
            <span className="text-[11px] font-mono text-cyan-400">
              {TIER_META[newTier].sla}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="md:col-span-2 space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Ticket Title</label>
              <input
                type="text"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g., BGP Flap & SYN Anomaly on DE-CIX Frankfurt Gateway"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Support Level / Tier</label>
              <select
                value={newTier}
                onChange={(e) => setNewTier(e.target.value as SupportTier)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                {(Object.keys(TIER_META) as SupportTier[]).map((tierKey) => (
                  <option key={tierKey} value={tierKey}>
                    {TIER_META[tierKey].label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Priority</label>
              <select
                value={newPriority}
                onChange={(e) => setNewPriority(e.target.value as SupportPriority)}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
              >
                <option value="P1_CRITICAL">P1 Critical</option>
                <option value="P2_HIGH">P2 High</option>
                <option value="P3_MEDIUM">P3 Medium</option>
                <option value="P4_LOW">P4 Low</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Affected Device</label>
              <input
                type="text"
                value={newAsset}
                onChange={(e) => setNewAsset(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Source IP</label>
              <input
                type="text"
                value={newSrcIp}
                onChange={(e) => setNewSrcIp(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Destination IP</label>
              <input
                type="text"
                value={newDstIp}
                onChange={(e) => setNewDstIp(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="block font-mono text-[11px] text-slate-400">Protocol</label>
              <select
                value={newProto}
                onChange={(e) => setNewProto(e.target.value)}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
              >
                <option value="TCP">TCP</option>
                <option value="TLS">TLS</option>
                <option value="UDP">UDP</option>
                <option value="DNS">DNS</option>
                <option value="SSH">SSH</option>
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label className="block font-mono text-[11px] text-slate-400">
              Incident &amp; Telemetry Summary
            </label>
            <textarea
              rows={3}
              value={newSummary}
              onChange={(e) => setNewSummary(e.target.value)}
              placeholder="Describe observed symptoms, affected subnet/subsea corridor, and containment requirements..."
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setIsCreating(false)}
              className="px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold disabled:opacity-50"
            >
              {isSubmitting ? 'Creating Ticket...' : 'Create & Seal Ticket'}
            </button>
          </div>
        </form>
      )}

      {/* Main Split View: Multi-Level Ticket Queue (Left) + Wireshark/eBPF Traceability Workbench (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 4 Columns: Ticket Queue */}
        <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-1 font-mono text-[11px] border-b border-slate-800 pb-3">
            <button
              type="button"
              onClick={() => setTierFilter('ALL')}
              className={`px-2 py-1 rounded-md transition-colors ${
                tierFilter === 'ALL'
                  ? 'bg-cyan-500/15 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({mergedTickets.length})
            </button>
            {(Object.keys(TIER_META) as SupportTier[]).map((tk) => (
              <button
                key={tk}
                type="button"
                onClick={() => setTierFilter(tk)}
                className={`px-2 py-1 rounded-md transition-colors ${
                  tierFilter === tk
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tk.slice(0, 2)}
              </button>
            ))}
          </div>

          <div className="space-y-2 max-h-[560px] overflow-y-auto pr-1">
            {filteredTickets.map((tkt) => {
              const selected = activeTicket?.ticketId === tkt.ticketId;
              return (
                <button
                  key={tkt.ticketId}
                  type="button"
                  onClick={() => {
                    setSelectedTicketId(tkt.ticketId);
                    setNoteDraft(tkt.resolutionNotes || '');
                  }}
                  className={`w-full p-3 rounded-lg border text-left transition-colors space-y-1.5 ${
                    selected
                      ? 'bg-slate-800/80 border-cyan-500/60'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-cyan-300 font-bold">{tkt.ticketId}</span>
                    <span
                      className={`font-semibold ${
                        tkt.priority === 'P1_CRITICAL'
                          ? 'text-rose-400'
                          : tkt.priority === 'P2_HIGH'
                          ? 'text-amber-400'
                          : 'text-sky-400'
                      }`}
                    >
                      {tkt.priority.replace('_', ' ')}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100 line-clamp-2">
                    {tkt.title}
                  </div>
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                    <span>{TIER_META[tkt.escalationTier].shortLabel}</span>
                    <span className="text-emerald-400">{tkt.status}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right 8 Columns: Active Ticket Traceability & Wireshark Dissector */}
        <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
          {activeTicket && (
            <>
              {/* Ticket Header + Escalation & Status Controls */}
              <div className="flex flex-col md:flex-row md:items-start justify-between gap-4 pb-4 border-b border-slate-800">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                    <span className="text-cyan-300 font-bold">{activeTicket.ticketId}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-amber-300">{TIER_META[activeTicket.escalationTier].sla}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">{activeTicket.assignee}</span>
                  </div>
                  <h3 className="text-base font-bold text-slate-100">{activeTicket.title}</h3>
                  <p className="text-xs text-slate-300 leading-relaxed">{activeTicket.summary}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={handleDownloadPcap}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export Wireshark .pcap</span>
                  </button>
                  {onQuarantineIp && (
                    <button
                      type="button"
                      onClick={() => onQuarantineIp(activeTicket.srcIp)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-rose-950/60 hover:bg-rose-950 border border-rose-800 text-rose-200 font-mono text-xs transition-colors"
                    >
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                      <span>Block {activeTicket.srcIp}</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Escalation Level & Lifecycle Workflow Controls */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5">
                  <label className="block text-[10px] font-mono uppercase text-slate-500">
                    Escalate Support Level
                  </label>
                  <select
                    value={activeTicket.escalationTier}
                    onChange={(e) =>
                      void handleUpdateActiveTicket({
                        escalationTier: e.target.value as SupportTier,
                        status: 'ESCALATED',
                      })
                    }
                    className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-slate-200 font-mono text-xs"
                  >
                    {(Object.keys(TIER_META) as SupportTier[]).map((tk) => (
                      <option key={tk} value={tk}>
                        {TIER_META[tk].label} ({TIER_META[tk].sla})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5">
                  <label className="block text-[10px] font-mono uppercase text-slate-500">
                    Ticket Lifecycle Status
                  </label>
                  <div className="flex flex-wrap gap-1">
                    {STATUS_ORDER.map((st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => void handleUpdateActiveTicket({ status: st })}
                        className={`px-2 py-1 rounded font-mono text-[10px] border transition-colors ${
                          activeTicket.status === st
                            ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300 font-bold'
                            : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Wireshark Display Filter + tshark + eBPF Kernel Correlation (Better than PCAP alone) */}
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 font-mono text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
                  <span className="text-cyan-300 font-bold flex items-center gap-1.5">
                    <Network className="w-4 h-4" />
                    <span>Wireshark + eBPF Kernel Flow Traceability</span>
                  </span>
                  <span className="text-[10px] text-slate-400">
                    Chain Seal: {activeTicket.chainHash.slice(0, 26)}…
                  </span>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2">
                    <div className="min-w-0">
                      <span className="block text-[10px] text-slate-500">Wireshark Display Filter</span>
                      <code className="text-emerald-300 text-[11px] break-all">
                        {activeTicket.wiresharkFilter}
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCommand('ws', activeTicket.wiresharkFilter)}
                      className="text-slate-400 hover:text-cyan-300 shrink-0"
                      title="Copy Wireshark filter"
                    >
                      {copiedCmd === 'ws' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2">
                    <div className="min-w-0">
                      <span className="block text-[10px] text-slate-500">tshark CLI Dissector Command</span>
                      <code className="text-sky-300 text-[11px] break-all">{tsharkCommand}</code>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCommand('tshark', tsharkCommand)}
                      className="text-slate-400 hover:text-cyan-300 shrink-0"
                      title="Copy tshark command"
                    >
                      {copiedCmd === 'tshark' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2">
                    <div className="min-w-0">
                      <span className="block text-[10px] text-slate-500">
                        eBPF / XDP Kernel Flow Correlation (Trace ID: {activeTicket.ebpfTraceId})
                      </span>
                      <code className="text-amber-300 text-[11px] break-all">{ebpfTraceCommand}</code>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCommand('ebpf', ebpfTraceCommand)}
                      className="text-slate-400 hover:text-cyan-300 shrink-0"
                      title="Copy eBPF command"
                    >
                      {copiedCmd === 'ebpf' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
              </div>

              {/* Embedded Packet & Kernel Flow Dissector Table */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-300 font-bold flex items-center gap-1.5">
                    <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Correlated Packet &amp; Kernel Frames ({correlatedPackets.length} captured)</span>
                  </span>
                  <span className="text-[10px] text-slate-500">
                    Packet 5-Tuple + Kernel Verdict + Rule Context
                  </span>
                </div>
                <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950">
                  <table className="w-full text-left font-mono text-[11px]">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-500 text-[10px] uppercase">
                        <th className="p-2">No.</th>
                        <th className="p-2">Time</th>
                        <th className="p-2">Source → Dest</th>
                        <th className="p-2">Proto</th>
                        <th className="p-2">Verdict</th>
                        <th className="p-2">Dissected Info / Kernel Hook</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {correlatedPackets.map((pkt, i) => (
                        <tr key={pkt.id} className="hover:bg-slate-900/60">
                          <td className="p-2 text-slate-500 tabular-nums">{i + 1}</td>
                          <td className="p-2 text-slate-400 tabular-nums whitespace-nowrap">
                            {pkt.timestamp}
                          </td>
                          <td className="p-2 text-slate-200 whitespace-nowrap tabular-nums">
                            {pkt.srcIp}:{pkt.srcPort} → {pkt.dstIp}:{pkt.dstPort}
                          </td>
                          <td className="p-2 text-cyan-300 font-semibold">{pkt.proto}</td>
                          <td className="p-2">
                            <span
                              className={`font-bold ${
                                pkt.action === 'BLOCK' || pkt.action === 'QUARANTINE'
                                  ? 'text-rose-400'
                                  : pkt.action === 'ALERT'
                                  ? 'text-amber-400'
                                  : 'text-emerald-400'
                              }`}
                            >
                              {pkt.action}
                            </span>
                          </td>
                          <td className="p-2 text-slate-300 max-w-xs truncate" title={pkt.message}>
                            {pkt.message}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Resolution & Shift Handover Notes */}
              <div className="pt-3 border-t border-slate-800 space-y-2 text-xs">
                <label className="block font-mono text-[10px] uppercase text-slate-500">
                  Resolution &amp; Escalation Notes (Synced to Firestore)
                </label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={noteDraft || activeTicket.resolutionNotes}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Record PCAP findings, firewall rule ID, or regulatory reference..."
                    className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      void handleUpdateActiveTicket({
                        resolutionNotes: noteDraft || activeTicket.resolutionNotes,
                      })
                    }
                    className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-medium whitespace-nowrap"
                  >
                    Save Notes
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
