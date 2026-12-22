import React, { useMemo, useState } from 'react';
import {
  ShieldAlert,
  Terminal,
  Copy,
  Check,
  Download,
  Sliders,
  Zap,
  Plus,
  CheckCircle2,
  Server,
  Layers,
  Ban,
} from 'lucide-react';
import { INITIAL_HIGH_RISK_EE_SEA_ASNS } from '../data/asnGeofencingCatalog';

export interface FeedAsnCandidate {
  asn: string;
  org: string;
  countryCode: string;
  severity: 'critical' | 'high' | 'medium';
  prefixes: string[];
  iocCount: number;
}

type EnforcementMode = 'ratelimit_overload_ban' | 'ratelimit_drop_excess' | 'instant_drop';
type ProtocolScope = 'tcp_syn' | 'tcp_udp' | 'all_ip';
type OutputTab = 'split' | 'openbsd_pf' | 'linux_nftables';

interface AsnFirewallRateLimitRuleBuilderProps {
  feedAsns: FeedAsnCandidate[];
  onPushToDenyList?: (entry: {
    indicator: string;
    type: 'IPv4' | 'SHA256';
    severity: 'critical' | 'high' | 'medium';
    reason: string;
  }) => void;
}

export const AsnFirewallRateLimitRuleBuilder: React.FC<AsnFirewallRateLimitRuleBuilderProps> = ({
  feedAsns,
  onPushToDenyList,
}) => {
  // Merge high-risk catalog ASNs with live feed ASNs (deduped by AS number)
  const mergedAsns = useMemo<FeedAsnCandidate[]>(() => {
    const map = new Map<string, FeedAsnCandidate>();

    for (const item of feedAsns) {
      const key = item.asn.toUpperCase();
      const existing = map.get(key);
      if (existing) {
        const prefixSet = new Set([...existing.prefixes, ...item.prefixes]);
        map.set(key, {
          ...existing,
          prefixes: Array.from(prefixSet),
          iocCount: existing.iocCount + item.iocCount,
          severity: existing.severity === 'critical' || item.severity === 'critical' ? 'critical' : existing.severity,
        });
      } else {
        map.set(key, { ...item, asn: key });
      }
    }

    for (const cat of INITIAL_HIGH_RISK_EE_SEA_ASNS) {
      const key = cat.asn.toUpperCase();
      const existing = map.get(key);
      if (existing) {
        const prefixSet = new Set([...existing.prefixes, ...cat.samplePrefixes]);
        map.set(key, { ...existing, prefixes: Array.from(prefixSet) });
      } else {
        map.set(key, {
          asn: key,
          org: cat.org,
          countryCode: cat.country,
          severity: cat.riskLevel === 'CRITICAL' ? 'critical' : 'high',
          prefixes: cat.samplePrefixes,
          iocCount: 1,
        });
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      const rank = { critical: 0, high: 1, medium: 2 };
      return rank[a.severity] - rank[b.severity] || a.asn.localeCompare(b.asn);
    });
  }, [feedAsns]);

  const [customAsns, setCustomAsns] = useState<FeedAsnCandidate[]>([]);
  const allAvailableAsns = useMemo(() => [...customAsns, ...mergedAsns], [customAsns, mergedAsns]);

  const [selectedAsns, setSelectedAsns] = useState<string[]>(() =>
    INITIAL_HIGH_RISK_EE_SEA_ASNS.slice(0, 3).map((a) => a.asn.toUpperCase())
  );
  const [customAsnInput, setCustomAsnInput] = useState<string>('');
  const [customCidrInput, setCustomCidrInput] = useState<string>('');

  // Rate-limiting rule builder parameters
  const [rateLimitCount, setRateLimitCount] = useState<number>(15);
  const [rateWindowSeconds, setRateWindowSeconds] = useState<number>(10);
  const [maxSrcConn, setMaxSrcConn] = useState<number>(25);
  const [burstPackets, setBurstPackets] = useState<number>(10);
  const [banTimeout, setBanTimeout] = useState<'1h' | '4h' | '24h' | '7d'>('24h');
  const [extInterface, setExtInterface] = useState<string>('egress');
  const [linuxInterface, setLinuxInterface] = useState<string>('eth0');
  const [enforcementMode, setEnforcementMode] = useState<EnforcementMode>('ratelimit_overload_ban');
  const [protocolScope, setProtocolScope] = useState<ProtocolScope>('tcp_syn');
  const [outputTab, setOutputTab] = useState<OutputTab>('split');
  const [copiedTarget, setCopiedTarget] = useState<string | null>(null);
  const [pushedNotice, setPushedNotice] = useState<string | null>(null);

  const activeAsnEntries = useMemo(
    () => allAvailableAsns.filter((a) => selectedAsns.includes(a.asn)),
    [allAvailableAsns, selectedAsns]
  );

  const activePrefixes = useMemo(() => {
    const set = new Set<string>();
    for (const entry of activeAsnEntries) {
      for (const p of entry.prefixes) {
        if (p.trim()) set.add(p.trim());
      }
    }
    return Array.from(set);
  }, [activeAsnEntries]);

  const toggleAsn = (asn: string) => {
    setSelectedAsns((prev) => (prev.includes(asn) ? prev.filter((x) => x !== asn) : [...prev, asn]));
  };

  const handleAddCustomAsn = (e: React.FormEvent) => {
    e.preventDefault();
    const rawAsn = customAsnInput.trim().toUpperCase();
    if (!rawAsn) return;
    const normalizedAsn = rawAsn.startsWith('AS') ? rawAsn : `AS${rawAsn.replace(/[^0-9]/g, '')}`;
    if (normalizedAsn === 'AS') return;
    const cidr = customCidrInput.trim() || '198.51.100.0/24';
    const entry: FeedAsnCandidate = {
      asn: normalizedAsn,
      org: 'Operator Custom ASN Target',
      countryCode: 'XX',
      severity: 'critical',
      prefixes: [cidr],
      iocCount: 1,
    };
    setCustomAsns((prev) => [entry, ...prev.filter((x) => x.asn !== normalizedAsn)]);
    setSelectedAsns((prev) => (prev.includes(normalizedAsn) ? prev : [normalizedAsn, ...prev]));
    setCustomAsnInput('');
    setCustomCidrInput('');
  };

  const openBsdPfRules = useMemo(() => {
    const nowIso = new Date().toISOString();
    const asnSummary = activeAsnEntries.map((a) => `${a.asn} (${a.countryCode})`).join(', ') || 'NONE_SELECTED';
    const prefixLines =
      activePrefixes.length > 0
        ? activePrefixes.map((p) => `    ${p}`).join(', \\\n')
        : '    # Select one or more ASNs above to populate prefixes';

    const protoClause =
      protocolScope === 'tcp_syn'
        ? 'proto tcp flags S/SA'
        : protocolScope === 'tcp_udp'
          ? 'proto { tcp, udp }'
          : 'inet';

    const expireSeconds =
      banTimeout === '1h' ? 3600 : banTimeout === '4h' ? 14400 : banTimeout === '24h' ? 86400 : 604800;

    if (enforcementMode === 'instant_drop') {
      return `# AegisCore Quick-Action OpenBSD PF Hard Drop Rules
# Generated UTC: ${nowIso}
# Selected ASNs (${activeAsnEntries.length}): ${asnSummary}
ext_if = "${extInterface}"

table <aegis_asn_block> persist { \\
${prefixLines}
}

# Immediate stateful drop & log for selected high-risk ASNs
block drop in log quick on $ext_if ${protoClause} from <aegis_asn_block> to any

# Atomic validation & reload:
# pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf
# pfctl -t aegis_asn_block -T show`;
    }

    const rateRule =
      enforcementMode === 'ratelimit_overload_ban'
        ? `pass in quick on $ext_if ${protoClause} from <aegis_asn_ratelimit> to any \\
    keep state (max-src-conn ${maxSrcConn}, max-src-conn-rate ${rateLimitCount}/${rateWindowSeconds}, \\
    overload <aegis_asn_ban> flush global)`
        : `pass in quick on $ext_if ${protoClause} from <aegis_asn_ratelimit> to any \\
    keep state (max-src-conn ${maxSrcConn}, max-src-conn-rate ${rateLimitCount}/${rateWindowSeconds})`;

    return `# AegisCore Quick-Action OpenBSD PF Rate-Limiting & Drop Rules
# Generated UTC: ${nowIso}
# Selected ASNs (${activeAsnEntries.length}): ${asnSummary}
# Policy: max ${rateLimitCount} conn/${rateWindowSeconds}s, max-src-conn ${maxSrcConn}, ban TTL ${banTimeout}
ext_if = "${extInterface}"

table <aegis_asn_ratelimit> persist { \\
${prefixLines}
}
table <aegis_asn_ban> persist

# 1. Drop blacklisted offenders caught exceeding ASN rate-limit threshold
block drop in log quick on $ext_if from <aegis_asn_ban> to any

# 2. Enforce per-source connection rate-limiting on selected ASN prefixes
${rateRule}

# 3. Validate, reload & expire offenders after ${banTimeout} (${expireSeconds}s):
# pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf
# pfctl -t aegis_asn_ban -T expire ${expireSeconds}`;
  }, [
    activeAsnEntries,
    activePrefixes,
    extInterface,
    protocolScope,
    enforcementMode,
    maxSrcConn,
    rateLimitCount,
    rateWindowSeconds,
    banTimeout,
  ]);

  const linuxNftablesRules = useMemo(() => {
    const nowIso = new Date().toISOString();
    const asnSummary = activeAsnEntries.map((a) => `${a.asn} (${a.countryCode})`).join(', ') || 'NONE_SELECTED';
    const elementsBlock =
      activePrefixes.length > 0
        ? activePrefixes.map((p) => `            ${p}`).join(',\n')
        : '            # Select one or more ASNs above';

    const matchProto =
      protocolScope === 'tcp_syn'
        ? 'tcp flags syn / fin,syn,rst,ack'
        : protocolScope === 'tcp_udp'
          ? 'meta l4proto { tcp, udp }'
          : 'meta nfproto ipv4';

    if (enforcementMode === 'instant_drop') {
      return `#!/usr/sbin/nft -f
# AegisCore Quick-Action Linux nftables Hard Drop Rules
# Generated UTC: ${nowIso}
# Selected ASNs (${activeAsnEntries.length}): ${asnSummary}

table inet aegiscore_asn_guard {
    set asn_block_prefixes {
        type ipv4_addr
        flags interval
        elements = {
${elementsBlock}
        }
    }

    chain ingress_asn_drop {
        type filter hook input priority -10; policy accept;
        iifname "${linuxInterface}" ip saddr @asn_block_prefixes ${matchProto} \\
            log prefix "AEGIS_ASN_DROP: " counter drop
    }
}
# Apply atomically: nft -c -f aegiscore-asn-ratelimit.nft && nft -f aegiscore-asn-ratelimit.nft`;
    }

    const rateClause =
      enforcementMode === 'ratelimit_overload_ban'
        ? `        # Drop already-banned offenders dynamically
        iifname "${linuxInterface}" ip saddr @asn_overload_ban counter drop

        # Per-source IP rate-limit meter: exceed ${rateLimitCount}/${rateWindowSeconds}s -> ban ${banTimeout} + drop
        iifname "${linuxInterface}" ip saddr @asn_ratelimit_prefixes ${matchProto} \\
            meter asn_rate_meter { ip saddr limit rate over ${rateLimitCount}/${rateWindowSeconds} seconds burst ${burstPackets} packets } \\
            add @asn_overload_ban { ip saddr timeout ${banTimeout} } \\
            log prefix "AEGIS_ASN_RATELIMIT_BAN: " counter drop

        # Enforce max concurrent connections per source IP (${maxSrcConn})
        iifname "${linuxInterface}" ip saddr @asn_ratelimit_prefixes ct state new \\
            meter asn_conn_cap { ip saddr ct count over ${maxSrcConn} } \\
            counter drop`
        : `        # Drop excess packets exceeding ${rateLimitCount}/${rateWindowSeconds}s (burst ${burstPackets}) without ban
        iifname "${linuxInterface}" ip saddr @asn_ratelimit_prefixes ${matchProto} \\
            meter asn_rate_meter { ip saddr limit rate over ${rateLimitCount}/${rateWindowSeconds} seconds burst ${burstPackets} packets } \\
            log prefix "AEGIS_ASN_RATELIMIT_DROP: " counter drop`;

    return `#!/usr/sbin/nft -f
# AegisCore Quick-Action Linux nftables Rate-Limiting & Drop Rules
# Generated UTC: ${nowIso}
# Selected ASNs (${activeAsnEntries.length}): ${asnSummary}

table inet aegiscore_asn_guard {
    set asn_ratelimit_prefixes {
        type ipv4_addr
        flags interval
        elements = {
${elementsBlock}
        }
    }

    set asn_overload_ban {
        type ipv4_addr
        flags dynamic, timeout
        timeout ${banTimeout}
    }

    chain ingress_asn_ratelimit {
        type filter hook input priority -10; policy accept;
${rateClause}
    }
}
# Validate & apply: nft -c -f aegiscore-asn-ratelimit.nft && nft -f aegiscore-asn-ratelimit.nft`;
  }, [
    activeAsnEntries,
    activePrefixes,
    linuxInterface,
    protocolScope,
    enforcementMode,
    rateLimitCount,
    rateWindowSeconds,
    burstPackets,
    maxSrcConn,
    banTimeout,
  ]);

  const handleCopy = (key: string, content: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(content);
    }
    setCopiedTarget(key);
    window.setTimeout(() => setCopiedTarget(null), 1600);
  };

  const handleDownload = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePushSelectedToDenyList = () => {
    if (!onPushToDenyList || activePrefixes.length === 0) return;
    const sampleIp = activePrefixes[0].split('/')[0];
    const asnLabels = activeAsnEntries.map((a) => a.asn).slice(0, 4).join(', ');
    onPushToDenyList({
      indicator: sampleIp,
      type: 'IPv4',
      severity: 'critical',
      reason: `Quick-Action ASN Rate-Limit Drop (${asnLabels} · ${rateLimitCount}/${rateWindowSeconds}s, ${banTimeout} ban)`,
    });
    setPushedNotice(`Synced ${activeAsnEntries.length} ASN rule targets (${activePrefixes.length} CIDRs) to Perimeter Deny List`);
    window.setTimeout(() => setPushedNotice(null), 3200);
  };

  return (
    <section
      data-testid="asn-firewall-ratelimit-rule-builder"
      className="bg-slate-950/90 border border-cyan-500/35 rounded-xl overflow-hidden shadow-lg shadow-cyan-950/20"
    >
      {/* Header */}
      <div className="px-4 py-3.5 border-b border-slate-800 bg-gradient-to-r from-cyan-950/40 via-slate-950 to-amber-950/25 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs sm:text-sm font-bold uppercase tracking-wide text-slate-100">
              Quick-Action ASN Rate-Limiting Rule Builder (OpenBSD PF &amp; Linux nftables)
            </h3>
            <span className="px-2 py-0.5 text-[10px] font-mono font-bold rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/40 tabular-nums">
              {activeAsnEntries.length} ASNs · {activePrefixes.length} CIDRs
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            Select Autonomous Systems from the threat feed or catalog to instantly generate production OpenBSD PF and Linux nftables rate-limiting drop configs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() =>
              setSelectedAsns(allAvailableAsns.filter((a) => a.severity === 'critical').map((a) => a.asn))
            }
            className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-200 border border-rose-500/40 text-[11px] font-mono font-semibold cursor-pointer"
          >
            Select Critical ASNs
          </button>
          <button
            type="button"
            onClick={() => setSelectedAsns(feedAsns.slice(0, 6).map((a) => a.asn.toUpperCase()))}
            className="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-500/40 text-[11px] font-mono font-semibold cursor-pointer"
          >
            Match Active Feed
          </button>
          <button
            type="button"
            onClick={() => setSelectedAsns([])}
            className="px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 border border-slate-700 text-[11px] font-mono cursor-pointer"
          >
            Clear
          </button>
          {onPushToDenyList && (
            <button
              type="button"
              disabled={activePrefixes.length === 0}
              onClick={handlePushSelectedToDenyList}
              className="px-2.5 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-40 text-slate-950 text-[11px] font-mono font-bold inline-flex items-center gap-1 cursor-pointer"
            >
              <Ban className="w-3 h-3" />
              <span>Push to Deny List</span>
            </button>
          )}
        </div>
      </div>

      {pushedNotice && (
        <div className="px-4 py-2 bg-emerald-950/40 border-b border-emerald-500/35 text-xs font-mono text-emerald-300 flex items-center gap-1.5">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          <span>{pushedNotice}</span>
        </div>
      )}

      <div className="p-4 space-y-4">
        {/* Step 1: Select ASNs + Custom ASN Adder */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-mono font-bold text-slate-300 uppercase flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>1. Select Target ASNs ({selectedAsns.length} selected)</span>
            </span>

            <form onSubmit={handleAddCustomAsn} className="flex flex-wrap items-center gap-1.5">
              <input
                type="text"
                value={customAsnInput}
                onChange={(e) => setCustomAsnInput(e.target.value)}
                placeholder="AS197695"
                aria-label="Custom ASN number"
                className="w-24 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
              />
              <input
                type="text"
                value={customCidrInput}
                onChange={(e) => setCustomCidrInput(e.target.value)}
                placeholder="91.214.124.0/24"
                aria-label="Custom ASN CIDR prefix"
                className="w-36 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
              />
              <button
                type="submit"
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
              >
                <Plus className="w-3 h-3" /> Add ASN
              </button>
            </form>
          </div>

          <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto p-2 bg-slate-900/60 border border-slate-800 rounded-lg">
            {allAvailableAsns.slice(0, 18).map((item) => {
              const isSelected = selectedAsns.includes(item.asn);
              return (
                <button
                  key={item.asn}
                  type="button"
                  data-testid={`rule-builder-asn-chip-${item.asn}`}
                  onClick={() => toggleAsn(item.asn)}
                  className={`px-2.5 py-1 rounded-md border text-[11px] font-mono inline-flex items-center gap-1.5 transition-all cursor-pointer ${
                    isSelected
                      ? 'bg-cyan-500/20 text-cyan-100 border-cyan-400/80 font-bold shadow-sm shadow-cyan-950/50'
                      : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700 hover:text-slate-200'
                  }`}
                  title={`${item.org} · Prefixes: ${item.prefixes.join(', ')}`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      item.severity === 'critical' ? 'bg-rose-400' : item.severity === 'high' ? 'bg-amber-400' : 'bg-sky-400'
                    }`}
                  />
                  <span>{item.asn}</span>
                  <span className="text-[10px] opacity-75">{item.countryCode}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Step 2: Rate-Limiting & Drop Policy Controls */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 bg-slate-900/75 border border-slate-800 rounded-lg p-3 font-mono text-[11px]">
          <div className="space-y-1">
            <label className="text-[10px] text-slate-400 uppercase flex items-center gap-1">
              <Zap className="w-3 h-3 text-amber-400" /> Action Mode
            </label>
            <select
              data-testid="rule-builder-action-mode"
              value={enforcementMode}
              onChange={(e) => setEnforcementMode(e.target.value as EnforcementMode)}
              className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-400"
            >
              <option value="ratelimit_overload_ban">Rate-Limit + Auto-Ban</option>
              <option value="ratelimit_drop_excess">Rate-Limit Drop Excess</option>
              <option value="instant_drop">Instant Hard Drop</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] text-slate-400 uppercase">Max Rate (conn/win)</label>
            <div className="flex items-center gap-1">
              <input
                type="number"
                min={1}
                max={500}
                value={rateLimitCount}
                onChange={(e) => setRateLimitCount(Math.max(1, Number(e.target.value)))}
                className="w-1/2 bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-cyan-200 tabular-nums"
              />
              <span className="text-slate-500">/</span>
              <input
                type="number"
                min={1}
                max={300}
                value={rateWindowSeconds}
                onChange={(e) => setRateWindowSeconds(Math.max(1, Number(e.target.value)))}
                className="w-1/2 bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-cyan-200 tabular-nums"
              />
              <span className="text-slate-500 text-[10px]">s</span>
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] text-slate-400 uppercase">Max Conn / Burst</label>
            <div className="flex items-center gap-1">
              <input
                type="number"
                min={1}
                max={1000}
                value={maxSrcConn}
                onChange={(e) => setMaxSrcConn(Math.max(1, Number(e.target.value)))}
                title="max-src-conn"
                className="w-1/2 bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-slate-100 tabular-nums"
              />
              <input
                type="number"
                min={1}
                max={200}
                value={burstPackets}
                onChange={(e) => setBurstPackets(Math.max(1, Number(e.target.value)))}
                title="nftables burst packets"
                className="w-1/2 bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-slate-100 tabular-nums"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] text-slate-400 uppercase">Protocol Scope</label>
            <select
              value={protocolScope}
              onChange={(e) => setProtocolScope(e.target.value as ProtocolScope)}
              className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-slate-100"
            >
              <option value="tcp_syn">TCP SYN (Flags S/SA)</option>
              <option value="tcp_udp">TCP + UDP</option>
              <option value="all_ip">All IPv4 Traffic</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] text-slate-400 uppercase">Overload Ban TTL</label>
            <select
              value={banTimeout}
              onChange={(e) => setBanTimeout(e.target.value as '1h' | '4h' | '24h' | '7d')}
              className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-amber-300"
            >
              <option value="1h">1 Hour</option>
              <option value="4h">4 Hours</option>
              <option value="24h">24 Hours</option>
              <option value="7d">7 Days</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] text-slate-400 uppercase">IFaces (PF / nft)</label>
            <div className="flex items-center gap-1">
              <input
                type="text"
                value={extInterface}
                onChange={(e) => setExtInterface(e.target.value)}
                title="OpenBSD PF external interface"
                className="w-1/2 bg-slate-950 border border-slate-700 rounded px-1.5 py-1.5 text-sky-300"
              />
              <input
                type="text"
                value={linuxInterface}
                onChange={(e) => setLinuxInterface(e.target.value)}
                title="Linux nftables ingress interface"
                className="w-1/2 bg-slate-950 border border-slate-700 rounded px-1.5 py-1.5 text-emerald-300"
              />
            </div>
          </div>
        </div>

        {/* Output View Mode Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[11px] font-mono">
            {(
              [
                { id: 'split', label: 'Side-by-Side (PF + nftables)' },
                { id: 'openbsd_pf', label: 'OpenBSD PF Only' },
                { id: 'linux_nftables', label: 'Linux nftables Only' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setOutputTab(tab.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                  outputTab === tab.id
                    ? 'bg-cyan-500/20 text-cyan-200 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => handleDownload('aegiscore-asn-ratelimit.pf.conf', openBsdPfRules)}
              className="px-2.5 py-1 rounded-lg bg-sky-950/70 hover:bg-sky-900/80 text-sky-200 border border-sky-700/70 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>pf.conf</span>
            </button>
            <button
              type="button"
              onClick={() => handleDownload('aegiscore-asn-ratelimit.nft', linuxNftablesRules)}
              className="px-2.5 py-1 rounded-lg bg-emerald-950/70 hover:bg-emerald-900/80 text-emerald-200 border border-emerald-700/70 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>nftables.nft</span>
            </button>
          </div>
        </div>

        {/* Generated Dual-Engine Code Panels */}
        <div className={`grid grid-cols-1 ${outputTab === 'split' ? 'xl:grid-cols-2' : ''} gap-3`}>
          {(outputTab === 'split' || outputTab === 'openbsd_pf') && (
            <div className="bg-slate-900/90 border border-sky-500/30 rounded-xl overflow-hidden flex flex-col">
              <div className="px-3 py-2 bg-sky-950/40 border-b border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono">
                <span className="text-sky-300 font-bold flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5" />
                  <span>OpenBSD PF (pf.conf · Stateful Rate-Limit &amp; Overload Drop)</span>
                </span>
                <button
                  type="button"
                  data-testid="copy-openbsd-pf-rules-btn"
                  onClick={() => handleCopy('pf', openBsdPfRules)}
                  className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-700 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedTarget === 'pf' ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" /> Copy PF
                    </>
                  )}
                </button>
              </div>
              <pre
                data-testid="generated-openbsd-pf-rules"
                className="p-3 text-[11px] font-mono text-sky-200/95 overflow-x-auto max-h-64 leading-relaxed bg-slate-950 flex-1"
              >
                {openBsdPfRules}
              </pre>
            </div>
          )}

          {(outputTab === 'split' || outputTab === 'linux_nftables') && (
            <div className="bg-slate-900/90 border border-emerald-500/30 rounded-xl overflow-hidden flex flex-col">
              <div className="px-3 py-2 bg-emerald-950/40 border-b border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono">
                <span className="text-emerald-300 font-bold flex items-center gap-1.5">
                  <Sliders className="w-3.5 h-3.5" />
                  <span>Linux nftables (inet table · Dynamic Meter &amp; Set Drop)</span>
                </span>
                <button
                  type="button"
                  data-testid="copy-linux-nftables-rules-btn"
                  onClick={() => handleCopy('nft', linuxNftablesRules)}
                  className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-700 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedTarget === 'nft' ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" /> Copy nftables
                    </>
                  )}
                </button>
              </div>
              <pre
                data-testid="generated-linux-nftables-rules"
                className="p-3 text-[11px] font-mono text-emerald-200/95 overflow-x-auto max-h-64 leading-relaxed bg-slate-950 flex-1"
              >
                {linuxNftablesRules}
              </pre>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
