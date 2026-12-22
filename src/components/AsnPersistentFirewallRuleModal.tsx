import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  Flame,
  Network,
  Radio,
  Shield,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useI18n } from '../i18n/translations';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

interface AsnPersistentFirewallRuleModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialAsn: string;
  initialTab?:
    | 'rtbh_pf'
    | 'flowspec_aspa'
    | 'both'
    | 'bgp_rtbh'
    | 'openbsd_pf'
    | 'linux_nftables'
    | 'shell_bundle';
  allIocs: ThreatIntelIoc[];
  filteredIocs?: ThreatIntelIoc[];
  onEnforceIps?: (ips: string[], asn: string) => void;
}

interface AsnSummaryOption {
  asn: string;
  org: string;
  countryCode: string;
  iocs: ThreatIntelIoc[];
  ipCidrs: string[];
  domains: string[];
  criticalCount: number;
  highCount: number;
}

function extractAsnCode(raw?: string): string | null {
  if (!raw) return null;
  const m = raw.match(/AS\d+/i);
  return m ? m[0].toUpperCase() : null;
}

function normalizeToHostOrPrefix(value: string): string {
  const trimmed = value.trim();
  if (trimmed.includes('/')) return trimmed;
  return `${trimmed}/32`;
}

export const AsnPersistentFirewallRuleModal: React.FC<AsnPersistentFirewallRuleModalProps> = ({
  isOpen,
  onClose,
  initialAsn,
  initialTab = 'rtbh_pf',
  allIocs,
  filteredIocs,
  onEnforceIps,
}) => {
  const { lang } = useI18n();
  const [activeTab, setActiveTab] = useState<
    | 'rtbh_pf'
    | 'flowspec_aspa'
    | 'both'
    | 'bgp_rtbh'
    | 'openbsd_pf'
    | 'linux_nftables'
    | 'shell_bundle'
  >(initialTab);
  const [flowSpecProto, setFlowSpecProto] = useState<'tcp443' | 'tcp22' | 'udp53' | 'udp123' | 'any'>('tcp443');
  const [flowSpecAction, setFlowSpecAction] = useState<'discard' | 'ratelimit' | 'redirect'>('discard');
  const [flowSpecDualStack, setFlowSpecDualStack] = useState<boolean>(true);
  const [aspaStrictMode, setAspaStrictMode] = useState<boolean>(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [enforcedNotice, setEnforcedNotice] = useState<string | null>(null);
  const rtbhDiagramSvgRef = useRef<SVGSVGElement | null>(null);

  const asnOptions = useMemo<AsnSummaryOption[]>(() => {
    const map = new Map<string, AsnSummaryOption>();
    allIocs.forEach((ioc) => {
      const code = extractAsnCode(ioc.geolocation?.asn);
      if (!code) return;
      const org =
        (ioc.geolocation?.asn || '')
          .replace(new RegExp(code, 'i'), '')
          .replace(/^[\s·\-:(]+/, '')
          .replace(/[)\s]+$/, '')
          .trim() ||
        ioc.threatActor ||
        'External AS';
      const cc = (ioc.geolocation?.countryCode || 'XX').toUpperCase();
      const existing = map.get(code);
      if (!existing) {
        map.set(code, {
          asn: code,
          org,
          countryCode: cc,
          iocs: [ioc],
          ipCidrs: ioc.type === 'IPv4' || ioc.type === 'CIDR' ? [ioc.indicatorValue] : [],
          domains: ioc.type === 'Domain' ? [ioc.indicatorValue] : [],
          criticalCount: ioc.severity === 'critical' ? 1 : 0,
          highCount: ioc.severity === 'high' ? 1 : 0,
        });
      } else {
        existing.iocs.push(ioc);
        if (
          (ioc.type === 'IPv4' || ioc.type === 'CIDR') &&
          !existing.ipCidrs.includes(ioc.indicatorValue)
        ) {
          existing.ipCidrs.push(ioc.indicatorValue);
        }
        if (ioc.type === 'Domain' && !existing.domains.includes(ioc.indicatorValue)) {
          existing.domains.push(ioc.indicatorValue);
        }
        if (ioc.severity === 'critical') existing.criticalCount += 1;
        if (ioc.severity === 'high') existing.highCount += 1;
      }
    });
    return Array.from(map.values()).sort(
      (a, b) =>
        b.criticalCount - a.criticalCount ||
        b.highCount - a.highCount ||
        b.iocs.length - a.iocs.length
    );
  }, [allIocs]);

  const resolvedInitialAsn = useMemo(() => {
    const rawTrimmed = initialAsn.trim();
    if (rawTrimmed.includes(',') || rawTrimmed.includes(';')) {
      return 'FILTERED_ASN_BATCH';
    }
    const normalized = extractAsnCode(rawTrimmed) || rawTrimmed.toUpperCase();
    if (normalized && asnOptions.some((o) => o.asn === normalized)) return normalized;
    if (normalized) {
      const digitsOnly = normalized.replace(/^AS/i, '');
      const partial = asnOptions.find(
        (o) =>
          o.asn.includes(normalized) ||
          (digitsOnly && o.asn.replace(/^AS/i, '').includes(digitsOnly)) ||
          o.org.toUpperCase().includes(normalized)
      );
      if (partial) return partial.asn;
    }
    if (filteredIocs && filteredIocs.length > 0 && filteredIocs.length < allIocs.length) {
      const firstFilteredAsn = extractAsnCode(filteredIocs[0].geolocation?.asn);
      if (firstFilteredAsn) return firstFilteredAsn;
    }
    return asnOptions[0]?.asn || 'AS24940';
  }, [initialAsn, asnOptions, filteredIocs, allIocs.length]);

  const [selectedAsn, setSelectedAsn] = useState<string>(resolvedInitialAsn);

  useEffect(() => {
    if (isOpen) {
      setSelectedAsn(resolvedInitialAsn);
      setActiveTab(initialTab);
      setEnforcedNotice(null);
    }
  }, [isOpen, resolvedInitialAsn, initialTab]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose]);

  const activeEntry = useMemo<AsnSummaryOption>(() => {
    if (selectedAsn === 'FILTERED_ASN_BATCH' && filteredIocs && filteredIocs.length > 0) {
      const uniqueAsns = Array.from(
        new Set(
          filteredIocs
            .map((i) => extractAsnCode(i.geolocation?.asn))
            .filter((x): x is string => Boolean(x))
        )
      );
      return {
        asn: uniqueAsns.join('+') || initialAsn.trim().toUpperCase() || 'FILTERED_ASN',
        org: `Filtered ASN Batch (${uniqueAsns.length || 1} networks)`,
        countryCode: 'MULTI',
        iocs: filteredIocs,
        ipCidrs: Array.from(
          new Set(
            filteredIocs
              .filter((i) => i.type === 'IPv4' || i.type === 'CIDR')
              .map((i) => i.indicatorValue)
          )
        ),
        domains: Array.from(
          new Set(filteredIocs.filter((i) => i.type === 'Domain').map((i) => i.indicatorValue))
        ),
        criticalCount: filteredIocs.filter((i) => i.severity === 'critical').length,
        highCount: filteredIocs.filter((i) => i.severity === 'high').length,
      };
    }

    const found = asnOptions.find((o) => o.asn === selectedAsn);
    if (found) return found;
    return {
      asn: selectedAsn || 'AS24940',
      org: 'Selected Autonomous System',
      countryCode: 'XX',
      iocs: [],
      ipCidrs: ['198.51.100.0/24'],
      domains: [],
      criticalCount: 0,
      highCount: 0,
    };
  }, [asnOptions, selectedAsn, filteredIocs, initialAsn]);

  const asnDigits = activeEntry.asn.replace(/[^0-9]/g, '').slice(0, 12) || '0';
  const tableSlug = `aegiscore_as${asnDigits}`;
  const effectiveIpCidrs =
    activeEntry.ipCidrs.length > 0 ? activeEntry.ipCidrs : ['198.51.100.0/24'];
  const rtbhPrefixes = effectiveIpCidrs.map(normalizeToHostOrPrefix);
  const timestampUtc = useMemo(() => new Date().toISOString(), [selectedAsn, isOpen]);

  const bgpRtbhConfig = useMemo(() => {
    const bgpctlAddLines = rtbhPrefixes
      .map(
        (prefix) =>
          `bgpctl network add ${prefix} nexthop 192.0.2.1 community 65535:666 community no-export`
      )
      .join('\n');

    const bgpdNetworkLines = rtbhPrefixes
      .map((prefix) => `network ${prefix} set { nexthop blackhole community 65535:666 }`)
      .join('\n');

    const frrPrefixLines = rtbhPrefixes
      .map((prefix, idx) => `ip prefix-list PL-AEGIS-RTBH-AS${asnDigits} seq ${(idx + 1) * 10} permit ${prefix}`)
      .join('\n');

    const frrNullRoutes = rtbhPrefixes
      .map((prefix) => `ip route ${prefix} Null0 tag 666`)
      .join('\n');

    return `# ======================================================================
# AegisCore Edge — BGP Route-Based Remote Triggered Black Hole (RTBH)
# RFC 5635 / RFC 7999 (WELL-KNOWN BLACKHOLE COMMUNITY 65535:666)
# Target ASN : ${activeEntry.asn} (${activeEntry.org} · ${activeEntry.countryCode})
# Indicators : ${activeEntry.iocs.length} feed IOCs (${rtbhPrefixes.length} /32 or CIDR prefixes)
# Generated  : ${timestampUtc}
# ======================================================================

# --- A) OpenBSD OpenBGPD (/etc/bgpd.conf + live bgpctl injection) ---
# Ensure discard nexthop route exists once: route add -blackhole 192.0.2.1/32 127.0.0.1
${bgpdNetworkLines}

# Upstream / IXP RTBH export policy (RFC 7999 community 65535:666 + source-as filter)
match to group "UPSTREAM_TRANSIT" community 65535:666 set { localpref 500 community no-export }
deny from any source-as ${asnDigits}

# Instant one-shot live OpenBGPD RTBH trigger (zero daemon restart):
${bgpctlAddLines}
bgpctl show rib community 65535:666

# --- B) FRRouting / Cisco-style vtysh RTBH Route-Map ---
configure terminal
${frrNullRoutes}
${frrPrefixLines}
route-map RM-AEGISCORE-RTBH-OUT permit 10
 match ip address prefix-list PL-AEGIS-RTBH-AS${asnDigits}
 set ip next-hop 192.0.2.1
 set community 65535:666 no-export
 set local-preference 500
exit
end
write memory`;
  }, [activeEntry, asnDigits, rtbhPrefixes, timestampUtc]);

  const bgpFlowSpecConfig = useMemo(() => {
    const protoMeta = {
      tcp443: {
        label: 'TCP/443 (HTTPS L4 Flood)',
        exabgp: 'protocol =tcp; destination-port =443;',
        frr: 'match protocol tcp\n match destination-port 443',
      },
      tcp22: {
        label: 'TCP/22 (SSH Credential Spray)',
        exabgp: 'protocol =tcp; destination-port =22;',
        frr: 'match protocol tcp\n match destination-port 22',
      },
      udp53: {
        label: 'UDP/53 (DNS Amplification)',
        exabgp: 'protocol =udp; source-port =53; packet-length >=512;',
        frr: 'match protocol udp\n match source-port 53\n match packet-length >= 512',
      },
      udp123: {
        label: 'UDP/123 (NTP Reflection)',
        exabgp: 'protocol =udp; source-port =123; packet-length >=468;',
        frr: 'match protocol udp\n match source-port 123\n match packet-length >= 468',
      },
      any: {
        label: 'All L3/L4 Traffic (Volumetric)',
        exabgp: 'protocol [ =tcp =udp =icmp ];',
        frr: 'match protocol tcp\n match protocol udp',
      },
    }[flowSpecProto];

    const actionMeta = {
      discard: {
        label: 'traffic-rate 0 (Wire-Speed Discard)',
        exabgp: 'discard;',
        frr: 'set traffic-rate 0',
      },
      ratelimit: {
        label: 'traffic-rate 100000 B/s (Surgical Police)',
        exabgp: 'rate-limit 100000;',
        frr: 'set traffic-rate 100000',
      },
      redirect: {
        label: 'redirect VRF 65500:999 (Scrubbing Center)',
        exabgp: 'redirect 65500:999;',
        frr: 'set redirect-ip 198.18.99.1',
      },
    }[flowSpecAction];

    const exaRules = rtbhPrefixes
      .map(
        (prefix) =>
          `announce flow route {\n  match {\n    source ${prefix};\n    ${protoMeta.exabgp}\n  }\n  then {\n    ${actionMeta.exabgp}\n  }\n}`
      )
      .join('\n\n');

    const v6Suffix = flowSpecDualStack
      ? `\n# --- IPv6 FlowSpec Companion (RFC 8956 · AFI=2 SAFI=133) ---\nannounce flow route {\n  match {\n    source 2001:db8:as${asnDigits}::/48;\n    ${protoMeta.exabgp}\n  }\n  then {\n    ${actionMeta.exabgp}\n  }\n}\n`
      : '';

    const frrPbr = rtbhPrefixes
      .map(
        (prefix, idx) =>
          `flowspec-rule AEGIS_FS_AS${asnDigits}_${idx + 1}\n match source-ip ${prefix}\n ${protoMeta.frr}\n ${actionMeta.frr}\nexit`
      )
      .join('\n');

    return `# ======================================================================
# AegisCore Edge — BGP FlowSpec (RFC 8955 IPv4${flowSpecDualStack ? ' + RFC 8956 IPv6' : ''})
# RFC 9117 Validation Enforced (Origin-AS Consistency Check)
# Target ASN : ${activeEntry.asn} (${activeEntry.org} · ${activeEntry.countryCode})
# Filter     : ${protoMeta.label}
# Action     : ${actionMeta.label}
# Generated  : ${timestampUtc}
# ======================================================================

# --- A) ExaBGP / FlowSpec Controller Injection (AFI 1 / SAFI 133${flowSpecDualStack ? ' + AFI 2 / SAFI 133' : ''}) ---
${exaRules}
${v6Suffix}
# --- B) FRRouting (bgpd) FlowSpec Policy-Based Routing ---
configure terminal
router bgp 65500
 address-family ipv4 flowspec
  local-install eth0
 exit-address-family
${flowSpecDualStack ? ' address-family ipv6 flowspec\n  local-install eth0\n exit-address-family\n' : ''}exit
${frrPbr}
end
write memory

# --- C) OpenBSD OpenBGPD / FlowSpec Safety Guard (RFC 9117) ---
# Match only prefixes where FlowSpec advertiser is best-path origin AS
# bgpctl show rib afi flowspec | grep -E "${rtbhPrefixes[0].split('/')[0]}"`;
  }, [activeEntry, asnDigits, flowSpecAction, flowSpecDualStack, flowSpecProto, rtbhPrefixes, timestampUtc]);

  const rpkiAspaConfig = useMemo(() => {
    const modePolicy = aspaStrictMode
      ? `# STRICT MODE (RFC 9234 + RPKI ASPA): Hard-drop invalid origin & route-leak paths
deny quick from ebgp ovs invalid
deny quick from ebgp avs invalid
allow from ebgp avs valid set localpref +20`
      : `# OBSERVE / TAG MODE: Tag invalid ASPA/ROV paths with local-pref downgrade & alert
match from ebgp ovs invalid set { localpref 50 community 65500:901 }
match from ebgp avs invalid set { localpref 40 community 65500:902 }`;

    return `# ======================================================================
# AegisCore Sovereign Routing — RPKI ROV + ASPA Route-Leak Guard
# Standards  : RFC 6811 (RPKI-ROV) · IETF RPKI ASPA · RFC 9234 (BGP Roles)
# Target ASN : ${activeEntry.asn} (${activeEntry.org} · ${activeEntry.countryCode})
# Policy Mode: ${aspaStrictMode ? 'STRICT REJECT (Drop Invalid ROV & ASPA Leaks)' : 'OBSERVE & TAG (Downgrade LocalPref)'}
# Generated  : ${timestampUtc}
# ======================================================================

# 1) OpenBSD 7.8 rpki-client(8) — Fetch & Cryptographically Validate ROAs + ASPAs
# Run via cron / systemd-timer every 15m -> outputs /var/db/rpki-client/openbgpd
rpki-client -v -B -o /var/db/rpki-client
bgpctl reload

# 2) OpenBGPD (/etc/bgpd.conf) — Native ROA + ASPA Tables & Peer Roles
include "/var/db/rpki-client/openbgpd"

# Explicit customer-to-provider ASPA override for sovereign transit protection
aspa-set {
  customer-as 65500 expires 1798761600 provider-as { 1299 3356 2914 }
}

group "UPSTREAM_TRANSIT" {
  role customer
  announce policy yes
  enforce neighbor-as yes
  rde evaluate all
}

# Block hostile originating ASN ${activeEntry.asn} & reject forged-origin / valley-free route leaks
deny quick from ebgp source-as ${asnDigits}
${modePolicy}

# 3) Live Verification Commands (OpenBGPD 7.8+)
# Verify RPKI ROV (ovs) and ASPA (avs) state for ${activeEntry.asn} prefixes:
bgpctl show rib source-as ${asnDigits} detail
bgpctl show tables | grep -E "roa-set|aspa-set"
bgpctl show rib avs invalid`;
  }, [activeEntry, asnDigits, aspaStrictMode, timestampUtc]);

  const openBsdPfConfig = useMemo(() => {
    const tableFileLines = effectiveIpCidrs.join('\n');
    const domainNotes =
      activeEntry.domains.length > 0
        ? `# Associated C2 Domains (bind to Unbound RPZ): ${activeEntry.domains.join(', ')}\n`
        : '';

    return `# ======================================================================
# AegisCore ZeroTrustBSD — Persistent OpenBSD PF ASN Drop Table
# Target ASN : ${activeEntry.asn} (${activeEntry.org} · ${activeEntry.countryCode})
# Indicators : ${activeEntry.iocs.length} feed IOCs (${effectiveIpCidrs.length} IPv4/CIDR entries)
# Generated  : ${timestampUtc}
# ======================================================================
${domainNotes}
# 1) Write persistent IP/CIDR table file: /etc/pf.tables/${tableSlug}.tbl
cat <<'EOF' > /etc/pf.tables/${tableSlug}.tbl
${tableFileLines}
EOF

# 2) Append persistent table & quick drop rules to /etc/pf.conf
table <${tableSlug}> persist counters file "/etc/pf.tables/${tableSlug}.tbl"

block drop in  quick log (all) on egress from <${tableSlug}> to any label "asn_drop_${asnDigits}_in"
block drop out quick log (all) on egress from any to <${tableSlug}> label "asn_drop_${asnDigits}_out"

# 3) Atomic syntax verify + live kernel table reload (zero packet drop on valid flows)
pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf
pfctl -t ${tableSlug} -T replace -f /etc/pf.tables/${tableSlug}.tbl
pfctl -t ${tableSlug} -T show -v`;
  }, [activeEntry, asnDigits, effectiveIpCidrs, tableSlug, timestampUtc]);

  const linuxNftablesConfig = useMemo(() => {
    const nftElements = effectiveIpCidrs.map((ip) => `            ${ip}`).join(',\n');
    return `#!/usr/sbin/nft -f
# ======================================================================
# AegisCore Sovereign Linux — Persistent nftables ASN Drop Rule
# Target ASN : ${activeEntry.asn} (${activeEntry.org} · ${activeEntry.countryCode})
# Indicators : ${activeEntry.iocs.length} feed IOCs (${effectiveIpCidrs.length} IPv4/CIDR entries)
# Generated  : ${timestampUtc}
# Persist at : /etc/nftables.d/${tableSlug}.nft
# ======================================================================

table inet ${tableSlug}_guard {
    set blocked_as${asnDigits}_v4 {
        type ipv4_addr
        flags interval, auto-merge
        comment "Persistent AegisCore ASN ${activeEntry.asn} drop set"
        elements = {
${nftElements}
        }
    }

    chain asn_input_drop {
        type filter hook input priority -10; policy accept;
        ip saddr @blocked_as${asnDigits}_v4 counter log prefix "[AEGISCORE-ASN-${asnDigits}-IN] " flags all drop
    }

    chain asn_forward_drop {
        type filter hook forward priority -10; policy accept;
        ip saddr @blocked_as${asnDigits}_v4 counter log prefix "[AEGISCORE-ASN-${asnDigits}-FWD] " flags all drop
        ip daddr @blocked_as${asnDigits}_v4 counter log prefix "[AEGISCORE-ASN-${asnDigits}-EGR] " flags all drop
    }

    chain asn_output_drop {
        type filter hook output priority -10; policy accept;
        ip daddr @blocked_as${asnDigits}_v4 counter log prefix "[AEGISCORE-ASN-${asnDigits}-OUT] " flags all drop
    }
}

# Validate & persist across reboots:
# nft -c -f /etc/nftables.d/${tableSlug}.nft && nft -f /etc/nftables.d/${tableSlug}.nft`;
  }, [activeEntry, asnDigits, effectiveIpCidrs, tableSlug, timestampUtc]);

  const combinedShellBundle = useMemo(() => {
    const bgpctlCommands = rtbhPrefixes
      .map(
        (prefix) =>
          `  bgpctl network add ${prefix} nexthop 192.0.2.1 community 65535:666 community no-export || true`
      )
      .join('\n');

    return `#!/bin/sh
set -eu
# AegisCore Unified BGP RTBH + OpenBSD PF / Linux nftables Provisioner (${activeEntry.asn})
OS="$(uname -s)"
if [ "$OS" = "OpenBSD" ]; then
  mkdir -p /etc/pf.tables
  cat <<'EOF_TBL' > /etc/pf.tables/${tableSlug}.tbl
${effectiveIpCidrs.join('\n')}
EOF_TBL
  pfctl -t ${tableSlug} -T replace -f /etc/pf.tables/${tableSlug}.tbl
  echo "[OK] OpenBSD PF table <${tableSlug}> updated with ${effectiveIpCidrs.length} entries."
  if command -v bgpctl >/dev/null 2>&1; then
${bgpctlCommands}
    echo "[OK] OpenBGPD RFC 7999 RTBH (65535:666) announced for ${rtbhPrefixes.length} prefixes."
  fi
elif [ "$OS" = "Linux" ]; then
  mkdir -p /etc/nftables.d
  cat <<'EOF_NFT' > /etc/nftables.d/${tableSlug}.nft
${linuxNftablesConfig}
EOF_NFT
  nft -c -f /etc/nftables.d/${tableSlug}.nft
  nft -f /etc/nftables.d/${tableSlug}.nft
  echo "[OK] Linux nftables set blocked_as${asnDigits}_v4 enforced (${effectiveIpCidrs.length} entries)."
else
  echo "Unsupported OS: $OS (expected OpenBSD or Linux)" >&2
  exit 1
fi`;
  }, [activeEntry.asn, asnDigits, effectiveIpCidrs, linuxNftablesConfig, rtbhPrefixes, tableSlug]);

  const handleCopy = async (content: string, key: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleDownload = (content: string, filename: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/85 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="BGP RTBH and OpenBSD PF ASN Table Rule Generator"
      data-testid="bgp-rtbh-pf-modal"
    >
      <div className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-6xl max-h-[92vh] flex flex-col overflow-hidden shadow-2xl">
        {/* Top Modal Header */}
        <div className="px-5 py-4 border-b border-slate-800 bg-slate-950 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="p-2 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-400 shrink-0">
              <Radio className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-bold text-slate-100 truncate">
                {lang === 'fr'
                  ? 'Générateur 1-Clic BGP RTBH (RFC 7999) & Table OpenBSD PF (ASN)'
                  : 'One-Click BGP Route-Based RTBH (RFC 7999) & OpenBSD pf Table Generator'}
              </h2>
              <p className="text-[11px] font-mono text-slate-400 truncate">
                {activeEntry.asn} · {activeEntry.org} ({activeEntry.countryCode}) ·{' '}
                <span className="text-rose-400 font-semibold">{rtbhPrefixes.length} RTBH Prefixes</span> ·{' '}
                <span className="text-emerald-400 font-semibold">
                  &lt;{tableSlug}&gt; ({effectiveIpCidrs.length} entries)
                </span>{' '}
                · <span className="text-cyan-400">{activeEntry.iocs.length} Total IOCs</span>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* ASN Selector Dropdown */}
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono">
              <Network className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <select
                value={selectedAsn}
                onChange={(e) => setSelectedAsn(e.target.value)}
                aria-label="Select ASN for BGP RTBH and OpenBSD pf table rules"
                className="bg-transparent text-slate-100 focus:outline-none cursor-pointer max-w-[230px]"
              >
                {filteredIocs && filteredIocs.length > 0 && initialAsn.trim() && (
                  <option value="FILTERED_ASN_BATCH" className="bg-slate-950 text-cyan-300">
                    Active ASN Filter ({filteredIocs.length} IOCs)
                  </option>
                )}
                {asnOptions.map((opt) => (
                  <option key={opt.asn} value={opt.asn} className="bg-slate-950 text-slate-100">
                    {opt.asn} · {opt.countryCode} ({opt.iocs.length} IOCs)
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
              aria-label="Close BGP RTBH and OpenBSD pf generator modal"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Action Bar & Mode Tabs */}
        <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/90 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <div className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-lg bg-slate-950 border border-slate-800">
            {(
              [
                { id: 'rtbh_pf', label: 'BGP RTBH + OpenBSD pf (Split)' },
                { id: 'flowspec_aspa', label: 'BGP FlowSpec (RFC 8955/8956) + RPKI ASPA' },
                { id: 'bgp_rtbh', label: 'BGP RTBH Only' },
                { id: 'openbsd_pf', label: 'OpenBSD pf Table' },
                { id: 'both', label: 'OpenBSD pf + nftables' },
                { id: 'shell_bundle', label: 'Unified .sh Deploy' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  activeTab === tab.id
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {onEnforceIps && (
              <button
                type="button"
                onClick={() => {
                  onEnforceIps(effectiveIpCidrs, activeEntry.asn);
                  setEnforcedNotice(
                    activeTab === 'flowspec_aspa'
                      ? `Published BGP FlowSpec (${flowSpecAction.toUpperCase()}) + RPKI ASPA guard & synced ${effectiveIpCidrs.length} ${activeEntry.asn} indicators into Global Deny List`
                      : `Triggered BGP RTBH (65535:666) + injected ${effectiveIpCidrs.length} ${activeEntry.asn} IP/CIDR entries into Global Deny List & OpenBSD pf <${tableSlug}>`
                  );
                }}
                className="px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/60 text-rose-200 font-bold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Flame className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                <span>
                  {activeTab === 'flowspec_aspa'
                    ? lang === 'fr'
                      ? 'Publier FlowSpec + ASPA'
                      : 'Publish FlowSpec + ASPA'
                    : lang === 'fr'
                      ? 'Appliquer RTBH + PF Live'
                      : 'Enforce RTBH + PF Live'}
                </span>
              </button>
            )}
            <button
              type="button"
              onClick={() =>
                handleDownload(
                  `${bgpFlowSpecConfig}\n\n${rpkiAspaConfig}`,
                  `${tableSlug}-flowspec-rpki-aspa.conf`
                )
              }
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-amber-800/70 text-amber-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>.flowspec.conf</span>
            </button>
            <button
              type="button"
              onClick={() => handleDownload(bgpRtbhConfig, `${tableSlug}-bgp-rtbh.conf`)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-rose-800/70 text-rose-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>.rtbh.conf</span>
            </button>
            <button
              type="button"
              onClick={() => handleDownload(openBsdPfConfig, `${tableSlug}-pf.conf`)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-emerald-800/70 text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>.pf.conf</span>
            </button>
            <button
              type="button"
              onClick={() => handleDownload(combinedShellBundle, `deploy_${tableSlug}_rtbh_pf.sh`)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-800/70 text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>.sh</span>
            </button>
          </div>
        </div>

        {/* Body Content */}
        <div className="p-5 overflow-y-auto space-y-4">
          {enforcedNotice && (
            <div className="rounded-xl bg-emerald-950/60 border border-emerald-700 px-3.5 py-2.5 text-xs font-mono text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{enforcedNotice}</span>
            </div>
          )}

          {/* LIVE VISUAL DIAGRAM: BGP RTBH (RFC 7999) + OpenBSD PF Dual-Stage Blackhole Architecture */}
          <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
              <span className="text-cyan-300 font-bold inline-flex items-center gap-1.5 uppercase">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                <span>
                  {lang === 'fr'
                    ? 'Schéma d’Architecture — Blackhole BGP RTBH (65535:666) + Table OpenBSD pf'
                    : 'Live Mitigation Diagram — BGP RTBH (65535:666) + OpenBSD pf Wire-Speed Drop'}
                </span>
              </span>
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="text-slate-400 tabular-nums">
                  {activeEntry.asn} · {rtbhPrefixes.length} prefixes → Null0 + &lt;{tableSlug}&gt;
                </span>
                <DiagramExportButtons
                  svgRef={rtbhDiagramSvgRef}
                  filenameBase={`aegiscore_rtbh_pf_architecture_${tableSlug}`}
                  svgBackground="#020617"
                  svgTitle={`BGP RTBH (65535:666) + OpenBSD pf Architecture — ${activeEntry.asn}`}
                  compact
                  testIdPrefix="rtbh-modal-diagram-export"
                  getArchimateModel={(): ArchimateModelSpec => ({
                    modelId: `rtbh-pf-modal-${tableSlug}`,
                    modelName: `BGP RTBH & OpenBSD pf Architecture (${activeEntry.asn})`,
                    documentation: `Dual-stage mitigation architecture for ${activeEntry.asn} (${activeEntry.countryCode}) covering ${activeEntry.iocs.length} indicators and ${rtbhPrefixes.length} IPv4/CIDR prefixes.`,
                    viewName: `BGP RTBH + OpenBSD pf Wire-Speed Drop (${activeEntry.asn})`,
                    nodes: [
                      {
                        id: 'origin-threat-asn',
                        name: `1. Origin Threat ASN: ${activeEntry.asn} (${activeEntry.countryCode})`,
                        type: 'CommunicationNetwork',
                        documentation: `${activeEntry.org} — ${activeEntry.iocs.length} IOCs (${activeEntry.criticalCount} critical, ${activeEntry.highCount} high).`,
                        x: 24,
                        y: 80,
                        w: 210,
                        h: 92,
                        fillRgb: [255, 228, 230],
                        lineRgb: [244, 63, 94],
                        properties: {
                          ASN: activeEntry.asn,
                          Country: activeEntry.countryCode,
                          Prefixes: String(rtbhPrefixes.length),
                          CriticalIOCs: String(activeEntry.criticalCount),
                          HighIOCs: String(activeEntry.highCount),
                        },
                      },
                      {
                        id: 'upstream-bgp-rtbh',
                        name: '2. Upstream BGP RTBH Router (RFC 7999 · 65535:666)',
                        type: 'Device',
                        documentation: `Carrier/IXP edge router blackholing ${rtbhPrefixes.length} prefixes via next-hop 192.0.2.1 (Null0) and deny source-as ${asnDigits}.`,
                        x: 290,
                        y: 80,
                        w: 230,
                        h: 92,
                        fillRgb: [254, 243, 199],
                        lineRgb: [245, 158, 11],
                        properties: {
                          Community: '65535:666',
                          NextHop: '192.0.2.1 (Null0)',
                          SourceASDeny: asnDigits,
                        },
                      },
                      {
                        id: 'null0-blackhole-drop',
                        name: 'Null0 Blackhole Drop Interface',
                        type: 'TechnologyFunction',
                        documentation: 'Hardware line-rate discard sinkhole preventing transit saturation.',
                        x: 315,
                        y: 220,
                        w: 180,
                        h: 58,
                        fillRgb: [254, 205, 211],
                        lineRgb: [225, 29, 72],
                      },
                      {
                        id: 'openbsd-pf-edge-table',
                        name: `3. OpenBSD pf Edge Table <${tableSlug}>`,
                        type: 'SystemSoftware',
                        documentation: `Persistent OpenBSD pf table with atomic pfctl -T replace enforcement and quick logging.`,
                        x: 580,
                        y: 80,
                        w: 235,
                        h: 92,
                        fillRgb: [209, 250, 229],
                        lineRgb: [16, 185, 129],
                        properties: {
                          Table: `<${tableSlug}>`,
                          Mode: 'persist counters · quick log',
                          Reload: 'pfctl -T replace (atomic)',
                        },
                      },
                      {
                        id: 'pf-kernel-quick-drop',
                        name: 'PF Kernel Quick Drop',
                        type: 'TechnologyFunction',
                        documentation: 'Wire-speed OpenBSD kernel packet drop for residual non-RTBH flows.',
                        x: 605,
                        y: 220,
                        w: 185,
                        h: 58,
                        fillRgb: [167, 243, 208],
                        lineRgb: [5, 150, 105],
                      },
                      {
                        id: 'sovereign-core-lan',
                        name: '4. Sovereign Core LAN (0% Leak)',
                        type: 'Node',
                        documentation: 'Protected sovereign infrastructure isolated from hostile ASN prefixes.',
                        x: 870,
                        y: 80,
                        w: 190,
                        h: 92,
                        fillRgb: [207, 250, 254],
                        lineRgb: [6, 182, 212],
                      },
                    ],
                    relationships: [
                      {
                        id: 'rel-asn-to-rtbh',
                        type: 'Flow',
                        sourceId: 'origin-threat-asn',
                        targetId: 'upstream-bgp-rtbh',
                        name: `${rtbhPrefixes.length} hostile prefixes`,
                      },
                      {
                        id: 'rel-rtbh-to-null0',
                        type: 'Triggering',
                        sourceId: 'upstream-bgp-rtbh',
                        targetId: 'null0-blackhole-drop',
                        name: '65535:666 → Null0',
                      },
                      {
                        id: 'rel-rtbh-to-pf',
                        type: 'Flow',
                        sourceId: 'upstream-bgp-rtbh',
                        targetId: 'openbsd-pf-edge-table',
                        name: 'Residual traffic',
                      },
                      {
                        id: 'rel-pf-to-rtbh-trigger',
                        type: 'Triggering',
                        sourceId: 'openbsd-pf-edge-table',
                        targetId: 'upstream-bgp-rtbh',
                        name: 'OpenBGPD Trigger: community 65535:666',
                      },
                      {
                        id: 'rel-pf-to-drop',
                        type: 'Realization',
                        sourceId: 'openbsd-pf-edge-table',
                        targetId: 'pf-kernel-quick-drop',
                        name: 'block drop quick',
                      },
                      {
                        id: 'rel-pf-to-core',
                        type: 'Serving',
                        sourceId: 'openbsd-pf-edge-table',
                        targetId: 'sovereign-core-lan',
                        name: 'Clean filtered egress',
                      },
                    ],
                  })}
                />
              </div>
            </div>

            <svg
              ref={rtbhDiagramSvgRef}
              viewBox="0 0 880 185"
              className="w-full h-auto"
              role="img"
              aria-label={`BGP RTBH and OpenBSD pf packet blackhole flow diagram for ${activeEntry.asn}`}
            >
              <defs>
                <marker id="rtbhArrowRose" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185" />
                </marker>
                <marker id="rtbhArrowAmber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24" />
                </marker>
                <marker id="rtbhArrowEmerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399" />
                </marker>
                <marker id="rtbhArrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#22d3ee" />
                </marker>
              </defs>

              {/* Animated packet / control-plane flow lines */}
              <path
                d="M 192 72 L 254 72"
                stroke="#fb7185"
                strokeWidth="2.4"
                fill="none"
                markerEnd="url(#rtbhArrowRose)"
                className="cti-arc-energy-stream"
              />
              <path
                d="M 358 110 L 358 142"
                stroke="#fb7185"
                strokeWidth="2"
                strokeDasharray="4 3"
                fill="none"
                markerEnd="url(#rtbhArrowRose)"
              />
              <path
                d="M 462 72 L 516 72"
                stroke="#fbbf24"
                strokeWidth="2"
                strokeDasharray="5 4"
                fill="none"
                markerEnd="url(#rtbhArrowAmber)"
              />
              <path
                d="M 622 110 L 622 142"
                stroke="#34d399"
                strokeWidth="2"
                strokeDasharray="4 3"
                fill="none"
                markerEnd="url(#rtbhArrowEmerald)"
              />
              <path
                d="M 728 72 L 764 72"
                stroke="#34d399"
                strokeWidth="2.2"
                fill="none"
                markerEnd="url(#rtbhArrowEmerald)"
              />
              {/* Control Plane BGP RTBH Trigger Arc from AegisCore SOAR */}
              <path
                d="M 622 30 C 622 6, 358 6, 358 30"
                stroke="#22d3ee"
                strokeWidth="1.8"
                strokeDasharray="6 3"
                fill="none"
                markerEnd="url(#rtbhArrowCyan)"
              />
              <text x="490" y="13" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                OpenBGPD Trigger: community 65535:666 · nexthop 192.0.2.1
              </text>

              {/* Node 1: Hostile Originating ASN */}
              <rect x="12" y="34" width="180" height="76" rx="10" fill="#1f0a13" stroke="#f43f5e" strokeWidth="1.6" />
              <text x="24" y="54" fill="#fda4af" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                1. ORIGIN THREAT ASN
              </text>
              <text x="24" y="73" fill="#fff1f2" fontSize="12.5" fontFamily="monospace" fontWeight="bold">
                {activeEntry.asn} ({activeEntry.countryCode})
              </text>
              <text x="24" y="90" fill="#fca5a5" fontSize="9" fontFamily="monospace">
                {activeEntry.iocs.length} IOCs · {rtbhPrefixes.length} IPv4/CIDR
              </text>
              <text x="24" y="102" fill="#fb7185" fontSize="8.5" fontFamily="monospace">
                Crit: {activeEntry.criticalCount} · High: {activeEntry.highCount}
              </text>

              {/* Node 2: Upstream IXP / Carrier RTBH or FlowSpec + ASPA Router */}
              <rect x="258" y="34" width="204" height="76" rx="10" fill="#0f172a" stroke={activeTab === 'flowspec_aspa' ? '#f59e0b' : '#fb7185'} strokeWidth="1.6" />
              <text x="270" y="54" fill={activeTab === 'flowspec_aspa' ? '#fbbf24' : '#fb7185'} fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                {activeTab === 'flowspec_aspa' ? '2. FLOWSPEC + RPKI ASPA' : '2. UPSTREAM BGP RTBH'}
              </text>
              <text x="270" y="72" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">
                {activeTab === 'flowspec_aspa'
                  ? `RFC 8955${flowSpecDualStack ? '/8956' : ''} · ASPA ${aspaStrictMode ? 'STRICT' : 'TAG'}`
                  : 'RFC 7999 · 65535:666'}
              </text>
              <text x="270" y="88" fill="#cbd5e1" fontSize="8.8" fontFamily="monospace">
                {activeTab === 'flowspec_aspa'
                  ? `Action: ${flowSpecAction} · ${flowSpecProto.toUpperCase()}`
                  : 'Next-Hop: 192.0.2.1 (Null0)'}
              </text>
              <text x="270" y="101" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">
                {activeTab === 'flowspec_aspa'
                  ? `deny avs invalid · source-as ${asnDigits}`
                  : `deny source-as ${asnDigits}`}
              </text>

              {/* Null0 / FlowSpec Action Pill */}
              <rect x="284" y="144" width="148" height="30" rx="7" fill="#4c0519" stroke={activeTab === 'flowspec_aspa' ? '#f59e0b' : '#f43f5e'} strokeWidth="1.2" />
              <text x="358" y="163" textAnchor="middle" fill="#fecdd3" fontSize="9.2" fontFamily="monospace" fontWeight="bold">
                {activeTab === 'flowspec_aspa' ? 'FLOWSPEC L3/L4 FILTER' : 'NULL0 BLACKHOLE DROP'}
              </text>

              {/* Node 3: OpenBSD PF Edge Firewall */}
              <rect x="520" y="34" width="208" height="76" rx="10" fill="#042f2e" stroke="#10b981" strokeWidth="1.6" />
              <text x="532" y="54" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                3. OPENBSD PF EDGE TABLE
              </text>
              <text x="532" y="72" fill="#ecfdf5" fontSize="10.5" fontFamily="monospace" fontWeight="bold">
                &lt;{tableSlug.slice(0, 18)}&gt;
              </text>
              <text x="532" y="88" fill="#a7f3d0" fontSize="8.8" fontFamily="monospace">
                persist counters · quick log
              </text>
              <text x="532" y="101" fill="#6ee7b7" fontSize="8.5" fontFamily="monospace">
                pfctl -T replace (atomic)
              </text>

              {/* PF Kernel Drop Pill */}
              <rect x="546" y="144" width="152" height="30" rx="7" fill="#064e3b" stroke="#34d399" strokeWidth="1.2" />
              <text x="622" y="163" textAnchor="middle" fill="#d1fae5" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                PF KERNEL QUICK DROP
              </text>

              {/* Node 4: Protected Sovereign Core */}
              <rect x="768" y="34" width="100" height="76" rx="10" fill="#082f49" stroke="#22d3ee" strokeWidth="1.6" />
              <text x="818" y="58" textAnchor="middle" fill="#67e8f9" fontSize="9" fontFamily="monospace" fontWeight="bold">
                SOVEREIGN
              </text>
              <text x="818" y="74" textAnchor="middle" fill="#f8fafc" fontSize="11" fontFamily="monospace" fontWeight="bold">
                CORE LAN
              </text>
              <text x="818" y="95" textAnchor="middle" fill="#34d399" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                0% LEAK
              </text>
            </svg>
          </div>

          {/* Extracted Indicators Summary Strip */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="text-slate-400">
              {lang === 'fr'
                ? 'Préfixes BGP RTBH & Table PF inclus :'
                : 'Included BGP RTBH & OpenBSD pf Indicators:'}
            </span>
            {effectiveIpCidrs.map((ip) => (
              <span
                key={ip}
                className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-amber-300"
              >
                {ip}
              </span>
            ))}
          </div>

          {activeTab === 'flowspec_aspa' ? (
            <div className="space-y-4">
              {/* Interactive FlowSpec + RPKI ASPA Controls */}
              <div className="bg-slate-950 border border-amber-800/60 rounded-xl p-3.5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
                <label className="space-y-1">
                  <span className="text-[10px] text-slate-400 block">L3/L4 Protocol Match (RFC 8955)</span>
                  <select
                    value={flowSpecProto}
                    onChange={(e) => setFlowSpecProto(e.target.value as typeof flowSpecProto)}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-amber-500"
                  >
                    <option value="tcp443">TCP/443 (HTTPS Flood)</option>
                    <option value="tcp22">TCP/22 (SSH Spray)</option>
                    <option value="udp53">UDP/53 (DNS Amp &gt;=512B)</option>
                    <option value="udp123">UDP/123 (NTP Reflection)</option>
                    <option value="any">All L3/L4 Volumetric</option>
                  </select>
                </label>

                <label className="space-y-1">
                  <span className="text-[10px] text-slate-400 block">Traffic Action (Ext-Community)</span>
                  <select
                    value={flowSpecAction}
                    onChange={(e) => setFlowSpecAction(e.target.value as typeof flowSpecAction)}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-amber-500"
                  >
                    <option value="discard">Discard (traffic-rate 0)</option>
                    <option value="ratelimit">Rate-Limit (100 KB/s)</option>
                    <option value="redirect">Redirect VRF 65500:999 (Scrub)</option>
                  </select>
                </label>

                <div className="space-y-1">
                  <span className="text-[10px] text-slate-400 block">Address Family</span>
                  <button
                    type="button"
                    onClick={() => setFlowSpecDualStack((prev) => !prev)}
                    className={`w-full px-2.5 py-1.5 rounded-lg border text-left transition-colors cursor-pointer ${
                      flowSpecDualStack
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                        : 'bg-slate-900 border-slate-700 text-slate-300'
                    }`}
                  >
                    {flowSpecDualStack ? 'IPv4 + IPv6 (RFC 8955/8956)' : 'IPv4 Only (RFC 8955)'}
                  </button>
                </div>

                <div className="space-y-1">
                  <span className="text-[10px] text-slate-400 block">RPKI ASPA Route-Leak Guard</span>
                  <button
                    type="button"
                    onClick={() => setAspaStrictMode((prev) => !prev)}
                    className={`w-full px-2.5 py-1.5 rounded-lg border text-left transition-colors cursor-pointer ${
                      aspaStrictMode
                        ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-200'
                        : 'bg-amber-500/15 border-amber-500/50 text-amber-200'
                    }`}
                  >
                    {aspaStrictMode ? 'Strict Reject (avs invalid)' : 'Observe & Downgrade Pref'}
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* BGP FlowSpec Column */}
                <div className="bg-slate-950 border border-amber-900/70 rounded-xl overflow-hidden flex flex-col">
                  <div className="px-3.5 py-2.5 border-b border-slate-800 bg-amber-950/30 flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-bold text-amber-300 inline-flex items-center gap-1.5">
                      <Radio className="w-3.5 h-3.5" />
                      <span>BGP FlowSpec (RFC 8955{flowSpecDualStack ? '/8956' : ''} + RFC 9117)</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopy(bgpFlowSpecConfig, 'flowspec')}
                      className="px-2.5 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'flowspec' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey === 'flowspec' ? 'Copied' : 'Copy FlowSpec'}</span>
                    </button>
                  </div>
                  <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[340px]">
                    {bgpFlowSpecConfig}
                  </pre>
                </div>

                {/* RPKI ROV + ASPA Column */}
                <div className="bg-slate-950 border border-emerald-900/70 rounded-xl overflow-hidden flex flex-col">
                  <div className="px-3.5 py-2.5 border-b border-slate-800 bg-emerald-950/30 flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-bold text-emerald-300 inline-flex items-center gap-1.5">
                      <Shield className="w-3.5 h-3.5" />
                      <span>RPKI ASPA + ROV Guard (OpenBGPD / rpki-client)</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopy(rpkiAspaConfig, 'aspa')}
                      className="px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'aspa' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey === 'aspa' ? 'Copied' : 'Copy ASPA'}</span>
                    </button>
                  </div>
                  <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[340px]">
                    {rpkiAspaConfig}
                  </pre>
                </div>
              </div>
            </div>
          ) : activeTab === 'rtbh_pf' ? (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* BGP RTBH Column */}
              <div className="bg-slate-950 border border-rose-900/70 rounded-xl overflow-hidden flex flex-col">
                <div className="px-3.5 py-2.5 border-b border-slate-800 bg-rose-950/30 flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-rose-300 inline-flex items-center gap-1.5">
                    <Radio className="w-3.5 h-3.5" />
                    <span>BGP Route-Based RTBH (RFC 7999 · 65535:666)</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy(bgpRtbhConfig, 'rtbh')}
                    className="px-2.5 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'rtbh' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedKey === 'rtbh' ? 'Copied' : 'Copy RTBH'}</span>
                  </button>
                </div>
                <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[340px]">
                  {bgpRtbhConfig}
                </pre>
              </div>

              {/* OpenBSD PF Column */}
              <div className="bg-slate-950 border border-emerald-900/70 rounded-xl overflow-hidden flex flex-col">
                <div className="px-3.5 py-2.5 border-b border-slate-800 bg-emerald-950/30 flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-emerald-300 inline-flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5" />
                    <span>OpenBSD pf Persistent Table (&lt;{tableSlug}&gt;)</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy(openBsdPfConfig, 'pf')}
                    className="px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'pf' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedKey === 'pf' ? 'Copied' : 'Copy PF'}</span>
                  </button>
                </div>
                <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[340px]">
                  {openBsdPfConfig}
                </pre>
              </div>
            </div>
          ) : activeTab === 'both' ? (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* OpenBSD PF Column */}
              <div className="bg-slate-950 border border-emerald-900/70 rounded-xl overflow-hidden flex flex-col">
                <div className="px-3.5 py-2.5 border-b border-slate-800 bg-emerald-950/30 flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-emerald-300 inline-flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5" />
                    <span>OpenBSD pf Persistent Table (&lt;{tableSlug}&gt;)</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy(openBsdPfConfig, 'pf')}
                    className="px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'pf' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedKey === 'pf' ? 'Copied' : 'Copy PF'}</span>
                  </button>
                </div>
                <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[340px]">
                  {openBsdPfConfig}
                </pre>
              </div>

              {/* Linux nftables Column */}
              <div className="bg-slate-950 border border-cyan-900/70 rounded-xl overflow-hidden flex flex-col">
                <div className="px-3.5 py-2.5 border-b border-slate-800 bg-cyan-950/30 flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-cyan-300 inline-flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Linux nftables Persistent Set (inet {tableSlug}_guard)</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy(linuxNftablesConfig, 'nft')}
                    className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'nft' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedKey === 'nft' ? 'Copied' : 'Copy nft'}</span>
                  </button>
                </div>
                <pre className="p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[340px]">
                  {linuxNftablesConfig}
                </pre>
              </div>
            </div>
          ) : (
            <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-bold text-slate-200">
                  {activeTab === 'bgp_rtbh'
                    ? `/etc/bgpd.conf + vtysh RTBH (RFC 7999 · 65535:666)`
                    : activeTab === 'openbsd_pf'
                      ? `/etc/pf.conf + /etc/pf.tables/${tableSlug}.tbl`
                      : activeTab === 'linux_nftables'
                        ? `/etc/nftables.d/${tableSlug}.nft`
                        : `deploy_${tableSlug}_rtbh_pf.sh (OpenBGPD + OpenBSD pf / Linux)`}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void handleCopy(
                      activeTab === 'bgp_rtbh'
                        ? bgpRtbhConfig
                        : activeTab === 'openbsd_pf'
                          ? openBsdPfConfig
                          : activeTab === 'linux_nftables'
                            ? linuxNftablesConfig
                            : combinedShellBundle,
                      activeTab
                    )
                  }
                  className="px-3 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 text-[11px] font-mono font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {copiedKey === activeTab ? (
                    <Check className="w-3.5 h-3.5" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  <span>{copiedKey === activeTab ? 'Copied!' : 'Copy Snippet'}</span>
                </button>
              </div>
              <pre className="p-4 text-[11.5px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[380px]">
                {activeTab === 'bgp_rtbh'
                  ? bgpRtbhConfig
                  : activeTab === 'openbsd_pf'
                    ? openBsdPfConfig
                    : activeTab === 'linux_nftables'
                      ? linuxNftablesConfig
                      : combinedShellBundle}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
