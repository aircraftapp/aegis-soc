import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Layers,
  Lock,
  Network,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';
import { FirewallNode } from '../types/security';

type CeWorkbenchTab =
  | 'pf_anchors'
  | 'bgp_rpki'
  | 'ce_tunnels'
  | 'bfd_failover'
  | 'telemetry_ids';

type TunnelTransport = 'wireguard' | 'ikev2' | 'l2tpv3';
type HealthProbeMode = 'bfd' | 'tcp_icmp';
type TelemetryTransport = 'grpc_protobuf' | 'syslog_tls' | 'http2_json';
type TelemetrySourceFilter = 'ALL' | 'IPFIX' | 'SURICATA' | 'ZEEK' | 'BFD';

interface PfAnchorSpec {
  id: string;
  name: string;
  labelEn: string;
  labelFr: string;
  enabled: boolean;
  ruleBlock: string;
  matchesPerSec: number;
}

interface BgpRibRoute {
  id: string;
  prefix: string;
  originAsn: string;
  peer: string;
  rpkiState: 'VALID' | 'INVALID' | 'NOTFOUND';
  localPref: number;
  community: string;
  hijackAttempt?: boolean;
}

interface TelemetryRecord {
  id: string;
  tsUtc: string;
  source: Exclude<TelemetrySourceFilter, 'ALL'>;
  severity: 'CRITICAL' | 'HIGH' | 'INFO';
  srcIp: string;
  dstIp: string;
  proto: string;
  summaryEn: string;
  summaryFr: string;
  rawPayload: Record<string, string | number | boolean>;
}

interface ZeroTrustBsdCeProfilePanelProps {
  firewalls?: FirewallNode[];
}

const INITIAL_PF_ANCHORS: PfAnchorSpec[] = [
  {
    id: 'enclave_vxlan',
    name: 'ztbsd/enclave_vxlan',
    labelEn: 'VXLAN Sovereign Enclave Ingress Guard',
    labelFr: 'Garde d’Entrée Enclave Souveraine VXLAN',
    enabled: true,
    matchesPerSec: 1842,
    ruleBlock: `pass in quick on $vxlan_enclave proto tcp to $enclave_svc port 443 keep state (max-src-conn 64, max-src-conn-rate 30/5, overload <ztbsd_asn_drop> flush global)`,
  },
  {
    id: 'ce_asn_filter',
    name: 'ztbsd/ce_asn_filter',
    labelEn: 'ASN Prefix & RTBH Dynamic Drop Table',
    labelFr: 'Table Dynamique de Rejet ASN & RTBH',
    enabled: true,
    matchesPerSec: 419,
    ruleBlock: `block drop in quick from <ztbsd_asn_drop> label "ztbsd-asn-rtbh"`,
  },
  {
    id: 'anti_spoof_urpf',
    name: 'ztbsd/anti_spoof_urpf',
    labelEn: 'Strict uRPF & Bogon Anti-Spoofing',
    labelFr: 'Anti-Usurpation uRPF Strict & Bogons',
    enabled: true,
    matchesPerSec: 94,
    ruleBlock: `antispoof quick for { $ext_if, $vxlan_enclave, wg0 }\nblock drop in quick from urpf-failed label "ztbsd-urpf-drop"`,
  },
  {
    id: 'carp_pfsync_ha',
    name: 'ztbsd/carp_pfsync_ha',
    labelEn: 'CARP VHID Failover & Encrypted pfsync',
    labelFr: 'Bascule CARP VHID & pfsync Chiffré',
    enabled: true,
    matchesPerSec: 312,
    ruleBlock: `pass quick on $sync_if proto pfsync keep state (no-sync)\npass quick on { $ext_if, $int_if } proto carp keep state (no-sync)`,
  },
  {
    id: 'mgmt_bastion',
    name: 'ztbsd/mgmt_bastion',
    labelEn: 'Zero-Trust Out-of-Band SSH / REST Control',
    labelFr: 'Contrôle Hors-Bande SSH / API REST Zero-Trust',
    enabled: true,
    matchesPerSec: 18,
    ruleBlock: `pass in quick on $mgmt_if proto tcp from <ztbsd_sdn_ctrl> to self port { 22, 8443 } flags S/SA modulate state`,
  },
];

const INITIAL_RIB_ROUTES: BgpRibRoute[] = [
  {
    id: 'r1',
    prefix: '10.240.0.0/16',
    originAsn: 'AS65001',
    peer: 'EU-Sovereign-VPC-RR1',
    rpkiState: 'VALID',
    localPref: 200,
    community: '65100:100 (eu-primary)',
  },
  {
    id: 'r2',
    prefix: '198.51.100.0/24',
    originAsn: 'AS65100',
    peer: 'FR-Paris-IX-CE2',
    rpkiState: 'VALID',
    localPref: 180,
    community: '65100:110 (sovereign-edge)',
  },
  {
    id: 'r3',
    prefix: '203.0.113.0/24',
    originAsn: 'AS24940',
    peer: 'Transit-Peer-East',
    rpkiState: 'INVALID',
    localPref: 50,
    community: '65001:666 (RTBH-candidate)',
    hijackAttempt: true,
  },
  {
    id: 'r4',
    prefix: '192.0.2.0/24',
    originAsn: 'AS64519',
    peer: 'DE-Frankfurt-Peer',
    rpkiState: 'NOTFOUND',
    localPref: 110,
    community: '65100:200 (quarantine-inspect)',
  },
];

const INITIAL_TELEMETRY: TelemetryRecord[] = [
  {
    id: 'tel-1',
    tsUtc: '13:41:09.142Z',
    source: 'SURICATA',
    severity: 'CRITICAL',
    srcIp: '185.220.101.44',
    dstIp: '10.240.12.18',
    proto: 'TCP/443',
    summaryEn: 'Inline IPS drop: TLS JA4 fingerprint matched hostile C2 over VXLAN enclave',
    summaryFr: 'Blocage IPS en ligne : empreinte TLS JA4 identifiée comme C2 sur enclave VXLAN',
    rawPayload: {
      event_type: 'alert',
      action: 'blocked',
      sid: 2049811,
      rev: 3,
      signature: 'ZTBSD ET JA4 Malicious Beacon',
      vxlan_vni: 4096,
      anchor: 'ztbsd/enclave_vxlan',
    },
  },
  {
    id: 'tel-2',
    tsUtc: '13:41:06.884Z',
    source: 'IPFIX',
    severity: 'INFO',
    srcIp: '10.10.4.22',
    dstIp: '10.240.88.10',
    proto: 'UDP/51820',
    summaryEn: 'IPFIX flow exported via gRPC/Protobuf: WireGuard wg0 steady 1.42 Gbps',
    summaryFr: 'Flux IPFIX exporté via gRPC/Protobuf : WireGuard wg0 stable à 1,42 Gbps',
    rawPayload: {
      observationDomainId: 65100,
      ingressInterface: 'vxlan0',
      egressInterface: 'wg0',
      octetDeltaCount: 178420912,
      packetDeltaCount: 129410,
      nis2_audit_seal: 'sha256:9f4c...d18a',
    },
  },
  {
    id: 'tel-3',
    tsUtc: '13:40:58.310Z',
    source: 'ZEEK',
    severity: 'HIGH',
    srcIp: '91.219.236.17',
    dstIp: '198.51.100.1',
    proto: 'TCP/179',
    summaryEn: 'Zeek passive BGP parser flagged unauthorized origin AS24940 prefix announcement',
    summaryFr: 'Analyse passive Zeek : annonce BGP non autorisée détectée depuis AS24940',
    rawPayload: {
      zeek_stream: 'bgp_notice',
      origin_asn: 24940,
      rpki_ovs: 'invalid',
      prefix: '203.0.113.0/24',
      action_recommended: 'community 65001:666',
    },
  },
  {
    id: 'tel-4',
    tsUtc: '13:40:51.005Z',
    source: 'BFD',
    severity: 'INFO',
    srcIp: '10.255.10.1',
    dstIp: '10.255.10.2',
    proto: 'UDP/3784',
    summaryEn: 'BFD RFC 5880 session UP: min-tx 50ms, min-rx 50ms, multiplier 3 (RTT 6.4ms)',
    summaryFr: 'Session BFD RFC 5880 UP : min-tx 50ms, min-rx 50ms, multiplicateur 3 (RTT 6,4ms)',
    rawPayload: {
      discriminator_local: 4102,
      discriminator_remote: 9811,
      state: 'UP',
      detect_time_ms: 150,
      rtt_ms: 6.4,
      carp_state: 'MASTER',
    },
  },
];

function pseudonymizeIp(ip: string): string {
  const parts = ip.split('.');
  if (parts.length !== 4) return 'eu-anon-hash';
  return `${parts[0]}.${parts[1]}.xxx.xxx [GDPR-SHA256]`;
}

export const ZeroTrustBsdCeProfilePanel: React.FC<ZeroTrustBsdCeProfilePanelProps> = ({
  firewalls = [],
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [activeTab, setActiveTab] = useState<CeWorkbenchTab>('pf_anchors');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // 1. PF Anchors + VXLAN / CARP state
  const [pfAnchors, setPfAnchors] = useState<PfAnchorSpec[]>(INITIAL_PF_ANCHORS);
  const [vxlanVni, setVxlanVni] = useState('4096');
  const [carpVhid, setCarpVhid] = useState('42');
  const [carpRole, setCarpRole] = useState<'MASTER' | 'BACKUP'>('MASTER');

  // 2. openbgpd + RPKI ROA state
  const [ribRoutes, setRibRoutes] = useState<BgpRibRoute[]>(INITIAL_RIB_ROUTES);
  const [enforceRpkiDrop, setEnforceRpkiDrop] = useState(true);
  const [targetAsn, setTargetAsn] = useState('AS24940');
  const [applyRtbhCommunity, setApplyRtbhCommunity] = useState(true);

  // 3. Multi-Cloud CE Tunnels state
  const [tunnel, setTunnel] = useState<TunnelTransport>('wireguard');
  const [peerEndpoint, setPeerEndpoint] = useState('203.0.113.10');
  const [vpcCidr, setVpcCidr] = useState('10.240.0.0/16');
  const [enableVxlanOverlay, setEnableVxlanOverlay] = useState(true);

  // 4. BFD / ICMP / TCP Active Probing & Pre-Loss Failover state
  const [probeMode, setProbeMode] = useState<HealthProbeMode>('bfd');
  const [primaryRttMs, setPrimaryRttMs] = useState(6);
  const [primaryLossPct, setPrimaryLossPct] = useState(0);
  const [primaryLinkCut, setPrimaryLinkCut] = useState(false);
  const [failoverEvents, setFailoverEvents] = useState<string[]>([
    '13:40:51Z · [BFD] Primary CE wg0 (10.255.10.2) UP · RTT 6ms · localpref 200 · CARP MASTER',
  ]);

  // 5. Telemetry IPFIX / Suricata / Zeek state
  const [telemetryTransport, setTelemetryTransport] =
    useState<TelemetryTransport>('grpc_protobuf');
  const [telemetryFilter, setTelemetryFilter] = useState<TelemetrySourceFilter>('ALL');
  const [gdprPseudonymize, setGdprPseudonymize] = useState(true);
  const [telemetryLogs, setTelemetryLogs] = useState<TelemetryRecord[]>(INITIAL_TELEMETRY);

  // Fleet stage/deploy state
  const [deployMessage, setDeployMessage] = useState<string | null>(null);

  const bsdFleetNodes = useMemo(
    () =>
      firewalls.filter(
        (fw) =>
          fw.type === 'openbsd_pf' ||
          fw.type === 'freebsd_ipfw' ||
          fw.type === 'opnsense' ||
          /openbsd|freebsd/i.test(fw.osVersion)
      ),
    [firewalls]
  );

  // Compute BFD pre-loss failover state
  const bfdDegraded = primaryLinkCut || primaryRttMs > 25 || primaryLossPct >= 0.5;
  const activeUplink = bfdDegraded ? 'SECONDARY (EU-Frankfurt-CE2)' : 'PRIMARY (EU-Paris-CE1)';
  const convergenceMs = probeMode === 'bfd' ? 150 : 600;
  const effectiveLocalPrefPrimary = bfdDegraded ? 80 : 200;
  const effectiveLocalPrefSecondary = bfdDegraded ? 220 : 150;

  const cleanAsnNum = targetAsn.replace(/[^0-9]/g, '') || '24940';

  const generatedPfConf = useMemo(() => {
    const cleanVni = vxlanVni.replace(/[^0-9]/g, '') || '4096';
    const cleanVhid = carpVhid.replace(/[^0-9]/g, '') || '42';
    const advskew = carpRole === 'MASTER' ? 0 : 100;
    const enabledBlocks = pfAnchors
      .filter((a) => a.enabled)
      .map(
        (a) =>
          `anchor "${a.name}" {\n    ${a.ruleBlock.replace(/\n/g, '\n    ')}\n}`
      )
      .join('\n\n');

    return [
      `# ZeroTrustBSD Sovereign CE — /etc/pf.conf (OpenBSD / FreeBSD)`,
      `# Enclave VXLAN VNI: ${cleanVni} | CARP vhid ${cleanVhid} (${carpRole}, advskew ${advskew})`,
      `set block-policy drop`,
      `set state-policy if-bound`,
      `set skip on lo`,
      `vxlan_enclave = "vxlan${cleanVni}"`,
      `table <ztbsd_asn_drop> persist file "/etc/ztbsd/as${cleanAsnNum}_drop.tbl"`,
      `table <ztbsd_sdn_ctrl> persist { 10.250.0.10, 10.250.0.11 }`,
      ``,
      enabledBlocks || '# (No anchors enabled)',
    ].join('\n');
  }, [carpRole, carpVhid, cleanAsnNum, pfAnchors, vxlanVni]);

  const generatedBgpdConf = useMemo(() => {
    const probeLine =
      probeMode === 'bfd'
        ? '    # BFD RFC 5880 pre-loss fast detection (50ms x 3 = 150ms)'
        : '    # Active TCP/ICMP health daemon monitors RTT < 25ms & loss < 0.5%';
    return [
      `# ZeroTrustBSD Customer-Edge — /etc/bgpd.conf (openbgpd + rpki-client)`,
      `AS 65100`,
      `router-id 198.51.100.1`,
      `roa-set { /* auto-synced via rpki-client -v */ }`,
      ``,
      `group "sovereign-multi-cloud-ce" {`,
      `    remote-as 65001`,
      `    announce IPv4 unicast`,
      `    depend on carp0`,
      probeLine,
      `    neighbor 10.255.10.2 { descr "EU-Paris-CE1"; set localpref ${effectiveLocalPrefPrimary} }`,
      `    neighbor 10.255.10.6 { descr "EU-Frankfurt-CE2"; set localpref ${effectiveLocalPrefSecondary} }`,
      `}`,
      ``,
      enforceRpkiDrop
        ? `deny from any ovs invalid                  # Strict RPKI Origin Validation`
        : `# WARNING: RPKI invalid drop disabled (audit-only mode)`,
      applyRtbhCommunity
        ? `match from any source-as ${cleanAsnNum} set community 65001:666  # RTBH Blackhole`
        : `# RTBH community tagging paused`,
      `deny from any AS ${cleanAsnNum}                           # Drop hostile origin AS${cleanAsnNum}`,
      `deny from any prefixlen > 24`,
    ].join('\n');
  }, [
    applyRtbhCommunity,
    cleanAsnNum,
    effectiveLocalPrefPrimary,
    effectiveLocalPrefSecondary,
    enforceRpkiDrop,
    probeMode,
  ]);

  const generatedTunnelConf = useMemo(() => {
    const cleanVni = vxlanVni.replace(/[^0-9]/g, '') || '4096';
    const overlaySnippet = enableVxlanOverlay
      ? [
          ``,
          `# VXLAN Sovereign Enclave Overlay (/etc/hostname.vxlan${cleanVni})`,
          `vnetid ${cleanVni} parent wg0 tunnel 10.255.10.1 10.255.10.2`,
          `inet 10.240.0.1 255.255.255.0 up`,
        ].join('\n')
      : '';

    if (tunnel === 'wireguard') {
      return [
        `# ZeroTrustBSD Multi-Cloud CE — WireGuard (/etc/hostname.wg0)`,
        `# Cipher: ChaCha20-Poly1305 | Handshake: Curve25519 + BLAKE2s | MTU: 1420`,
        `wgkey <sovereign-ed25519-private-key> wgport 51820 wgrtable 10`,
        `wgpeer <cloud-vpc-gw-pubkey> wgendpoint ${peerEndpoint} 51820 \\`,
        `    wgaip ${vpcCidr} wgaip 10.255.10.2/32 wgpka 15`,
        `inet 10.255.10.1 255.255.255.252`,
        `mtu 1420 up`,
        overlaySnippet,
      ].join('\n');
    }
    if (tunnel === 'ikev2') {
      return [
        `# ZeroTrustBSD Multi-Cloud CE — IPsec IKEv2 (/etc/iked.conf)`,
        `# AEAD: AES-256-GCM | DH: Curve25519 | Auth: ECDSA-P384 Sovereign PKI`,
        `ikev2 "ztbsd-ce-vpc-eu" active esp \\`,
        `    from 10.10.0.0/16 to ${vpcCidr} \\`,
        `    local 198.51.100.1 peer ${peerEndpoint} \\`,
        `    ikesa auth hmac-sha2-256 enc aes-256-gcm group curve25519 \\`,
        `    childsa enc aes-256-gcm group curve25519 \\`,
        `    srcid "ce-eu-01.zerotrustbsd.eu" dstid "vpc-gw.sovereign.eu"`,
        overlaySnippet,
      ].join('\n');
    }
    return [
      `# ZeroTrustBSD Multi-Cloud CE — L2TPv3 Carrier Pseudowire (/etc/hostname.l2tp0)`,
      `# RFC 3931 L2/L3 Encapsulation over IPsec Transport + CARP HA`,
      `create`,
      `tunnel 198.51.100.1 ${peerEndpoint}`,
      `l2tpv3 session-id 4096 peer-session-id 4096 cookie 0x7a74627364`,
      `inet 10.255.10.1 255.255.255.252`,
      `route add ${vpcCidr} 10.255.10.2`,
      `up`,
      overlaySnippet,
    ].join('\n');
  }, [enableVxlanOverlay, peerEndpoint, tunnel, vpcCidr, vxlanVni]);

  const generatedTelemetryCmd = useMemo(() => {
    const endpoint =
      telemetryTransport === 'grpc_protobuf'
        ? 'grpc://soc-ingest.sovereign.eu:4317 --format protobuf'
        : telemetryTransport === 'syslog_tls'
          ? 'tls+syslog://siem.sovereign.eu:6514 --format rfc5424-json'
          : 'https://ingest.sovereign.eu/v1/telemetry --format json-nd';
    return [
      `# ZeroTrustBSD Observability Pipeline (IPFIX + Suricata EVE + Zeek)`,
      `ztbsd-telemetryd \\`,
      `  --collector ${endpoint} \\`,
      `  --ipfix-domain 65100 --ipfix-template vxlan,asn,bfd \\`,
      `  --suricata-eve /var/log/suricata/eve.json \\`,
      `  --zeek-dir /var/log/zeek/current \\`,
      `  --nis2-audit-seal sha256-merkle \\`,
      gdprPseudonymize
        ? `  --gdpr-pseudonymize-client-ip eu-salt-rot24h`
        : `  --raw-forensic-ip-capture (authorized-soc-enclave-only)`,
    ].join('\n');
  }, [gdprPseudonymize, telemetryTransport]);

  const fullDownloadableBundle = useMemo(
    () =>
      [
        `########################################################################`,
        `# ZeroTrustBSD Sovereign CE Complete Profile Bundle`,
        `# Source Reference: https://github.com/vimanasystems/ZeroTrustBSD`,
        `# Generated: ${new Date().toISOString()}`,
        `# Compliance: EU NIS2 Directive Art. 21 & GDPR Art. 32`,
        `########################################################################`,
        ``,
        generatedPfConf,
        ``,
        generatedBgpdConf,
        ``,
        generatedTunnelConf,
        ``,
        generatedTelemetryCmd,
      ].join('\n'),
    [generatedBgpdConf, generatedPfConf, generatedTelemetryCmd, generatedTunnelConf]
  );

  const filteredTelemetry = useMemo(
    () =>
      telemetryLogs.filter(
        (rec) => telemetryFilter === 'ALL' || rec.source === telemetryFilter
      ),
    [telemetryFilter, telemetryLogs]
  );

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
  };

  const handleDownloadBundle = () => {
    const blob = new Blob([fullDownloadableBundle], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zerotrustbsd-ce-${tunnel}-as${cleanAsnNum}.conf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleToggleAnchor = (anchorId: string) => {
    setPfAnchors((prev) =>
      prev.map((a) => (a.id === anchorId ? { ...a, enabled: !a.enabled } : a))
    );
  };

  const handleInjectBgpHijack = () => {
    const hijackId = `hijack-${Date.now()}`;
    const newRoute: BgpRibRoute = {
      id: hijackId,
      prefix: '198.51.100.128/25',
      originAsn: `AS${cleanAsnNum}`,
      peer: 'External-Transit-Rogue',
      rpkiState: 'INVALID',
      localPref: 40,
      community: '65001:666 (RTBH-auto)',
      hijackAttempt: true,
    };
    setRibRoutes((prev) => [newRoute, ...prev.slice(0, 6)]);
    setTelemetryLogs((prev) => [
      {
        id: `tel-${Date.now()}`,
        tsUtc: new Date().toISOString().slice(11, 23) + 'Z',
        source: 'ZEEK',
        severity: 'CRITICAL',
        srcIp: '194.26.135.88',
        dstIp: '198.51.100.1',
        proto: 'TCP/179',
        summaryEn: `RPKI ROA violation blocked: ${newRoute.prefix} announced by ${newRoute.originAsn}`,
        summaryFr: `Violation RPKI ROA bloquée : ${newRoute.prefix} annoncé par ${newRoute.originAsn}`,
        rawPayload: {
          zeek_stream: 'bgp_hijack_alert',
          prefix: newRoute.prefix,
          origin_asn: newRoute.originAsn,
          rpki_ovs: 'invalid',
          enforced_drop: enforceRpkiDrop,
        },
      },
      ...prev,
    ]);
  };

  const handleTogglePrimaryCut = () => {
    const nextCut = !primaryLinkCut;
    setPrimaryLinkCut(nextCut);
    const ts = new Date().toISOString().slice(11, 19) + 'Z';
    if (nextCut) {
      setCarpRole('BACKUP');
      setFailoverEvents((prev) => [
        `${ts} · [${probeMode.toUpperCase()}] Primary CE degraded/cut -> failover in ${convergenceMs}ms -> Secondary localpref 220 + CARP preempt`,
        ...prev.slice(0, 5),
      ]);
      setTelemetryLogs((prev) => [
        {
          id: `tel-bfd-${Date.now()}`,
          tsUtc: new Date().toISOString().slice(11, 23) + 'Z',
          source: 'BFD',
          severity: 'HIGH',
          srcIp: '10.255.10.1',
          dstIp: '10.255.10.2',
          proto: probeMode === 'bfd' ? 'UDP/3784' : 'TCP/443',
          summaryEn: `Pre-loss failover completed in ${convergenceMs}ms to EU-Frankfurt-CE2`,
          summaryFr: `Bascule pré-perte achevée en ${convergenceMs}ms vers EU-Frankfurt-CE2`,
          rawPayload: {
            probe_mode: probeMode,
            detect_ms: convergenceMs,
            previous_uplink: 'EU-Paris-CE1',
            active_uplink: 'EU-Frankfurt-CE2',
            packet_loss_workloads: 0,
          },
        },
        ...prev,
      ]);
    } else {
      setPrimaryRttMs(6);
      setPrimaryLossPct(0);
      setCarpRole('MASTER');
      setFailoverEvents((prev) => [
        `${ts} · [${probeMode.toUpperCase()}] Primary CE restored -> RTT 6ms -> localpref 200 & CARP MASTER reclaimed`,
        ...prev.slice(0, 5),
      ]);
    }
  };

  const handleStageToFleet = () => {
    const targetCount = bsdFleetNodes.length || 2;
    setDeployMessage(
      isFr
        ? `Profil ZeroTrustBSD CE (pf.conf + openbgpd/RPKI + ${tunnel.toUpperCase()} + ${probeMode.toUpperCase()}) validé et poussé vers ${targetCount} nœuds BSD souverains.`
        : `ZeroTrustBSD CE profile (pf.conf + openbgpd/RPKI + ${tunnel.toUpperCase()} + ${probeMode.toUpperCase()}) verified and staged to ${targetCount} sovereign BSD nodes.`
    );
    window.setTimeout(() => setDeployMessage(null), 5000);
  };

  const rpkiValidCount = ribRoutes.filter((r) => r.rpkiState === 'VALID').length;
  const rpkiInvalidCount = ribRoutes.filter((r) => r.rpkiState === 'INVALID').length;
  const activeAnchorCount = pfAnchors.filter((a) => a.enabled).length;

  return (
    <div data-testid="zerotrustbsd-ce-profile-panel" className="space-y-5">
      {/* Header Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-300">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>vimanasystems/ZeroTrustBSD</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-300">OpenBSD &amp; FreeBSD Sovereign CE</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-emerald-300">NIS2 Art. 21 &amp; GDPR</span>
          </div>
          <h2 className="text-lg font-semibold text-slate-100">
            {isFr
              ? 'Console Customer-Edge (CE) ZeroTrustBSD — PF, openbgpd/RPKI, Tunnels, BFD & IPFIX'
              : 'ZeroTrustBSD Customer-Edge (CE) Control Plane — PF, openbgpd/RPKI, Tunnels, BFD & IPFIX'}
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            {isFr
              ? 'Banc d’ingénierie interactif aligné sur vimanasystems/ZeroTrustBSD : ancres pf.conf + VXLAN/CARP, validation RPKI openbgpd et communauté RTBH 65001:666, tunnels multi-cloud WireGuard / IPsec IKEv2 / L2TPv3, bascule pré-perte BFD/ICMP/TCP et pipeline IPFIX / Suricata / Zeek.'
              : 'Interactive engineering workbench aligned with vimanasystems/ZeroTrustBSD: anchored pf.conf + VXLAN/CARP, openbgpd RPKI ROA & 65001:666 RTBH, multi-cloud WireGuard / IPsec IKEv2 / L2TPv3 tunnels, BFD/ICMP/TCP pre-loss failover, and IPFIX / Suricata / Zeek observability.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleStageToFleet}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-mono font-bold transition-colors cursor-pointer"
          >
            <Server className="w-3.5 h-3.5" />
            <span>
              {isFr
                ? `Déployer sur Flotte BSD (${bsdFleetNodes.length || 2})`
                : `Stage to BSD Fleet (${bsdFleetNodes.length || 2})`}
            </span>
          </button>
          <button
            type="button"
            onClick={handleDownloadBundle}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>{isFr ? 'Exporter .conf' : 'Export .conf'}</span>
          </button>
          <a
            href="https://github.com/vimanasystems/ZeroTrustBSD"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-700/70 text-cyan-200 text-xs font-mono font-semibold transition-colors"
          >
            <span>GitHub</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      {deployMessage && (
        <div className="flex items-center gap-2.5 px-4 py-2.5 rounded-xl bg-emerald-950/60 border border-emerald-700/70 text-emerald-200 text-xs font-mono">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{deployMessage}</span>
        </div>
      )}

      {/* Live ZeroTrustBSD CE Telemetry KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
          <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            {isFr ? 'Ancres PF Actives' : 'Active PF Anchors'}
          </div>
          <div className="text-lg font-mono font-bold text-slate-100 tabular-nums mt-0.5">
            {activeAnchorCount}/{pfAnchors.length}
          </div>
          <div className="text-[10px] font-mono text-cyan-300 mt-0.5">
            VXLAN VNI {vxlanVni} · CARP {carpRole}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
          <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            openbgpd + RPKI
          </div>
          <div className="text-lg font-mono font-bold text-emerald-300 tabular-nums mt-0.5">
            {rpkiValidCount} VALID
          </div>
          <div className="text-[10px] font-mono text-rose-300 tabular-nums mt-0.5">
            {rpkiInvalidCount} INVALID ({enforceRpkiDrop ? 'DROP' : 'AUDIT'})
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
          <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            {isFr ? 'Tunnel Multi-Cloud' : 'Multi-Cloud Tunnel'}
          </div>
          <div className="text-lg font-mono font-bold text-cyan-300 uppercase mt-0.5">
            {tunnel}
          </div>
          <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
            Peer {peerEndpoint}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
          <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            {isFr ? 'Sonde / Convergence' : 'Probe / Failover'}
          </div>
          <div
            className={`text-lg font-mono font-bold tabular-nums mt-0.5 ${
              bfdDegraded ? 'text-amber-300' : 'text-emerald-300'
            }`}
          >
            {convergenceMs} ms
          </div>
          <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
            {probeMode === 'bfd' ? 'BFD RFC 5880' : 'TCP/ICMP Active'}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
          <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            {isFr ? 'Lien CE Actif' : 'Active CE Uplink'}
          </div>
          <div
            className={`text-xs font-mono font-bold mt-1.5 ${
              bfdDegraded ? 'text-amber-300' : 'text-emerald-300'
            }`}
          >
            {bfdDegraded ? 'EU-Frankfurt-CE2' : 'EU-Paris-CE1'}
          </div>
          <div className="text-[10px] font-mono text-slate-400 tabular-nums mt-1">
            RTT {primaryLinkCut ? 'TIMEOUT' : `${primaryRttMs}ms`} · LP {effectiveLocalPrefPrimary}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3">
          <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            IPFIX · IDS · RGPD
          </div>
          <div className="text-xs font-mono font-bold text-cyan-300 mt-1.5">
            {telemetryTransport === 'grpc_protobuf'
              ? 'gRPC / Protobuf'
              : telemetryTransport === 'syslog_tls'
                ? 'Syslog TLS'
                : 'HTTP/2 JSON'}
          </div>
          <div className="text-[10px] font-mono text-emerald-300 mt-1">
            {gdprPseudonymize ? 'NIS2 + GDPR Masked' : 'Raw Forensic Mode'}
          </div>
        </div>
      </div>

      {/* 5 Interactive ZeroTrustBSD CE Sub-Module Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-xl w-fit max-w-full">
        {(
          [
            {
              id: 'pf_anchors',
              labelEn: 'pf.conf Anchors & CARP',
              labelFr: 'Ancres pf.conf & CARP',
              icon: ShieldCheck,
            },
            {
              id: 'bgp_rpki',
              labelEn: 'openbgpd & RPKI ROA',
              labelFr: 'openbgpd & RPKI ROA',
              icon: Network,
            },
            {
              id: 'ce_tunnels',
              labelEn: 'WireGuard · IKEv2 · L2TPv3',
              labelFr: 'WireGuard · IKEv2 · L2TPv3',
              icon: Lock,
            },
            {
              id: 'bfd_failover',
              labelEn: 'BFD Probes & Failover',
              labelFr: 'Sondes BFD & Bascule',
              icon: Zap,
            },
            {
              id: 'telemetry_ids',
              labelEn: 'IPFIX · Suricata · Zeek',
              labelFr: 'IPFIX · Suricata · Zeek',
              icon: Activity,
            },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
                active
                  ? 'bg-cyan-950/90 text-cyan-200 border border-cyan-600/70 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{isFr ? tab.labelFr : tab.labelEn}</span>
            </button>
          );
        })}
      </div>

      {/* =================================================================== */}
      {/* MODULE 1: PF.CONF ANCHORS, VXLAN ENCLAVE & CARP HA                  */}
      {/* =================================================================== */}
      {activeTab === 'pf_anchors' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {isFr
                    ? 'Ancres PF Souveraines & Paramètres VXLAN / CARP'
                    : 'Sovereign PF Anchors & VXLAN / CARP Parameters'}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {isFr
                    ? 'Activez ou isolez chaque ancre pf.conf (pledge/unveil/W^X) pour régénérer la configuration OpenBSD/FreeBSD.'
                    : 'Toggle each pf.conf anchor to dynamically synthesize the hardened OpenBSD/FreeBSD enforcement policy.'}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  VXLAN VNI
                </label>
                <input
                  type="text"
                  value={vxlanVni}
                  onChange={(e) => setVxlanVni(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none tabular-nums"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  CARP VHID
                </label>
                <input
                  type="text"
                  value={carpVhid}
                  onChange={(e) => setCarpVhid(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none tabular-nums"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Rôle CARP' : 'CARP Role'}
                </label>
                <div className="grid grid-cols-2 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                  {(['MASTER', 'BACKUP'] as const).map((role) => (
                    <button
                      key={role}
                      type="button"
                      onClick={() => setCarpRole(role)}
                      className={`py-1 rounded text-[11px] font-mono cursor-pointer transition-colors ${
                        carpRole === role
                          ? role === 'MASTER'
                            ? 'bg-emerald-950 text-emerald-200 border border-emerald-600/70 font-semibold'
                            : 'bg-amber-950 text-amber-200 border border-amber-600/70 font-semibold'
                          : 'text-slate-400 hover:text-slate-200 border border-transparent'
                      }`}
                    >
                      {role}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              {pfAnchors.map((anchor) => (
                <div
                  key={anchor.id}
                  className={`p-3 rounded-lg border flex items-center justify-between gap-3 transition-colors ${
                    anchor.enabled
                      ? 'bg-slate-950/90 border-slate-700'
                      : 'bg-slate-950/40 border-slate-800/70 opacity-65'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono font-bold text-cyan-300">
                        {anchor.name}
                      </span>
                      <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                        {anchor.matchesPerSec} pkt/s
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-300 mt-0.5">
                      {isFr ? anchor.labelFr : anchor.labelEn}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleToggleAnchor(anchor.id)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border cursor-pointer shrink-0 transition-colors ${
                      anchor.enabled
                        ? 'bg-emerald-950/80 border-emerald-600/70 text-emerald-200'
                        : 'bg-slate-900 border-slate-700 text-slate-400'
                    }`}
                  >
                    {anchor.enabled ? 'ENFORCED' : 'BYPASSED'}
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  /etc/pf.conf — ZeroTrustBSD Anchored Ruleset
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('pf', generatedPfConf)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'pf' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isFr ? 'Copier pf.conf' : 'Copy pf.conf'}</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed max-h-[430px] overflow-y-auto">
              {generatedPfConf}
            </pre>
            <div className="text-[11px] font-mono text-slate-400 bg-slate-950/70 border border-slate-800 rounded-lg px-3 py-2">
              $ doas pfctl -nf /etc/pf.conf &amp;&amp; doas pfctl -a &quot;ztbsd/*&quot; -sr
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* MODULE 2: OPENBGPD & RPKI ROA VALIDATION + ASN RTBH                 */}
      {/* =================================================================== */}
      {activeTab === 'bgp_rpki' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {isFr
                    ? 'Table RIB openbgpd & Validation Origine RPKI (rpki-client)'
                    : 'openbgpd RIB & RPKI Origin Validation (rpki-client)'}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {isFr
                    ? 'Simulez un détournement de préfixe BGP et vérifiez le rejet immédiat OVS Invalid + communauté RTBH 65001:666.'
                    : 'Inject a rogue BGP prefix announcement and verify immediate RPKI OVS Invalid rejection and 65001:666 RTBH tagging.'}
                </p>
              </div>
              <button
                type="button"
                onClick={handleInjectBgpHijack}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-950/80 hover:bg-rose-900/80 border border-rose-700/80 text-rose-200 text-xs font-mono font-semibold cursor-pointer transition-colors"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{isFr ? 'Simuler Hijack BGP' : 'Inject BGP Hijack'}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label
                  htmlFor="ztbsd-asn-filter"
                  className="text-[10px] font-mono text-slate-400 uppercase"
                >
                  {isFr ? 'ASN Origine à Filtrer' : 'Origin ASN Filter'}
                </label>
                <input
                  id="ztbsd-asn-filter"
                  type="text"
                  value={targetAsn}
                  onChange={(e) => setTargetAsn(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none"
                />
              </div>

              <button
                type="button"
                onClick={() => setEnforceRpkiDrop((v) => !v)}
                className={`p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                  enforceRpkiDrop
                    ? 'bg-emerald-950/60 border-emerald-600/70 text-emerald-200'
                    : 'bg-amber-950/60 border-amber-600/70 text-amber-200'
                }`}
              >
                <div className="text-[10px] font-mono uppercase">RPKI OVS Invalid</div>
                <div className="text-xs font-mono font-bold mt-0.5">
                  {enforceRpkiDrop ? 'DENY (ENFORCED)' : 'LOG ONLY (AUDIT)'}
                </div>
              </button>

              <button
                type="button"
                onClick={() => setApplyRtbhCommunity((v) => !v)}
                className={`p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                  applyRtbhCommunity
                    ? 'bg-cyan-950/60 border-cyan-600/70 text-cyan-200'
                    : 'bg-slate-950 border-slate-700 text-slate-400'
                }`}
              >
                <div className="text-[10px] font-mono uppercase">RTBH Community</div>
                <div className="text-xs font-mono font-bold mt-0.5">
                  {applyRtbhCommunity ? '65001:666 ACTIVE' : 'DISABLED'}
                </div>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-[11px] border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                    <th className="py-2 pr-3">Prefix</th>
                    <th className="py-2 px-2">Origin ASN</th>
                    <th className="py-2 px-2">RPKI OVS</th>
                    <th className="py-2 px-2">LocalPref</th>
                    <th className="py-2 pl-2 text-right">Decision</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {ribRoutes.map((route) => {
                    const isAsnMatched =
                      route.originAsn.replace(/[^0-9]/g, '') === cleanAsnNum;
                    const dropped =
                      (route.rpkiState === 'INVALID' && enforceRpkiDrop) || isAsnMatched;
                    return (
                      <tr key={route.id} className="hover:bg-slate-800/40">
                        <td className="py-2.5 pr-3 text-slate-100 font-semibold tabular-nums">
                          {route.prefix}
                          <div className="text-[10px] text-slate-500 font-normal">
                            {route.peer}
                          </div>
                        </td>
                        <td className="py-2.5 px-2 text-cyan-300 tabular-nums">
                          {route.originAsn}
                        </td>
                        <td className="py-2.5 px-2">
                          <span
                            className={`font-bold ${
                              route.rpkiState === 'VALID'
                                ? 'text-emerald-400'
                                : route.rpkiState === 'INVALID'
                                  ? 'text-rose-400'
                                  : 'text-amber-300'
                            }`}
                          >
                            {route.rpkiState}
                          </span>
                        </td>
                        <td className="py-2.5 px-2 text-slate-300 tabular-nums">
                          {route.localPref}
                        </td>
                        <td className="py-2.5 pl-2 text-right">
                          {dropped ? (
                            <span className="text-rose-400 font-bold">
                              DROP {applyRtbhCommunity && isAsnMatched ? '+ 65001:666' : ''}
                            </span>
                          ) : (
                            <span className="text-emerald-400 font-bold">INSTALL FIB</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  /etc/bgpd.conf (openbgpd)
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('bgpd', generatedBgpdConf)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'bgpd' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isFr ? 'Copier' : 'Copy'}</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200/95 overflow-x-auto leading-relaxed">
              {generatedBgpdConf}
            </pre>
            <div className="text-[11px] font-mono text-slate-400 bg-slate-950/70 border border-slate-800 rounded-lg px-3 py-2">
              $ doas rpki-client -v &amp;&amp; doas bgpctl reload &amp;&amp; doas bgpctl show rib ovs invalid
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* MODULE 3: MULTI-CLOUD CE TUNNELS (WIREGUARD / IKEV2 / L2TPV3)       */}
      {/* =================================================================== */}
      {activeTab === 'ce_tunnels' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                {isFr
                  ? 'Matrice de Tunnels Customer-Edge Multi-Cloud'
                  : 'Multi-Cloud Customer-Edge Tunnel Matrix'}
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {isFr
                  ? 'Sélectionnez le transport cryptographique CE vers vos VPC (AWS, Azure, GCP, SecNumCloud) avec encapsulation VXLAN optionnelle.'
                  : 'Choose the sovereign CE transport to cloud VPC gateways with optional VXLAN enclave overlay.'}
              </p>
            </div>

            <div className="space-y-2">
              {(
                [
                  {
                    id: 'wireguard',
                    title: 'WireGuard (wg0)',
                    spec: 'ChaCha20-Poly1305 · Curve25519 · Kernel-native · MTU 1420',
                    bestForFr: 'Idéal pour maillage CE faible latence & rotation rapide de clés.',
                    bestForEn: 'Best for ultra-low-latency CE mesh & fast key rotation.',
                  },
                  {
                    id: 'ikev2',
                    title: 'IPsec / IKEv2 (iked + enc0)',
                    spec: 'AES-256-GCM · Curve25519 · ECDSA-P384 · RFC 7296',
                    bestForFr: 'Interopérabilité native passerelles VPN AWS/Azure/GCP & normes ANSSI.',
                    bestForEn: 'Native interoperability with AWS/Azure/GCP VPN gateways & ANSSI profiles.',
                  },
                  {
                    id: 'l2tpv3',
                    title: 'L2TPv3 Pseudowire (l2tp0)',
                    spec: 'RFC 3931 · L2/L3 Extension · 64-bit Cookie · Transport IPsec',
                    bestForFr: 'Extension L2 transparente entre sites souverains & datacenters.',
                    bestForEn: 'Transparent L2 extension across sovereign sites & multi-cloud DCs.',
                  },
                ] as const
              ).map((item) => {
                const active = tunnel === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setTunnel(item.id)}
                    className={`w-full text-left p-3 rounded-xl border transition-colors cursor-pointer ${
                      active
                        ? 'bg-slate-800/90 border-cyan-500/70 ring-1 ring-cyan-500/20'
                        : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono font-bold text-slate-100">
                        {item.title}
                      </span>
                      {active && (
                        <span className="text-[10px] font-mono text-cyan-300 font-semibold">
                          ACTIVE
                        </span>
                      )}
                    </div>
                    <div className="text-[10px] font-mono text-cyan-300/90 mt-1">
                      {item.spec}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      {isFr ? item.bestForFr : item.bestForEn}
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Passerelle VPC Distante' : 'Remote VPC Endpoint'}
                </label>
                <input
                  type="text"
                  value={peerEndpoint}
                  onChange={(e) => setPeerEndpoint(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'CIDR Enclave VPC' : 'Target VPC CIDR'}
                </label>
                <input
                  type="text"
                  value={vpcCidr}
                  onChange={(e) => setVpcCidr(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="button"
              onClick={() => setEnableVxlanOverlay((v) => !v)}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg border text-xs font-mono cursor-pointer transition-colors ${
                enableVxlanOverlay
                  ? 'bg-cyan-950/60 border-cyan-600/70 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-400'
              }`}
            >
              <span className="flex items-center gap-2">
                <Layers className="w-3.5 h-3.5" />
                <span>
                  {isFr
                    ? `Overlay Enclave VXLAN (VNI ${vxlanVni})`
                    : `VXLAN Enclave Overlay (VNI ${vxlanVni})`}
                </span>
              </span>
              <span className="font-bold">{enableVxlanOverlay ? 'ON' : 'OFF'}</span>
            </button>
          </div>

          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  {tunnel === 'wireguard'
                    ? '/etc/hostname.wg0'
                    : tunnel === 'ikev2'
                      ? '/etc/iked.conf'
                      : '/etc/hostname.l2tp0'}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('tunnel', generatedTunnelConf)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'tunnel' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isFr ? 'Copier config' : 'Copy config'}</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed">
              {generatedTunnelConf}
            </pre>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* MODULE 4: BFD / ICMP / TCP ACTIVE PROBING & PRE-LOSS FAILOVER       */}
      {/* =================================================================== */}
      {activeTab === 'bfd_failover' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {isFr
                    ? 'Simulateur Sondes Actives (BFD / ICMP / TCP) & Bascule Pré-Perte'
                    : 'Active Path Probing (BFD / ICMP / TCP) & Pre-Loss Failover Simulator'}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {isFr
                    ? 'Ajustez latence et perte sur le lien primaire ou injectez une coupure pour observer la convergence BGP LocalPref + CARP.'
                    : 'Degrade primary link RTT/loss or inject a fiber cut to observe BFD pre-loss BGP LocalPref & CARP convergence.'}
                </p>
              </div>
              <button
                type="button"
                onClick={handleTogglePrimaryCut}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border cursor-pointer transition-colors ${
                  primaryLinkCut
                    ? 'bg-emerald-950/80 hover:bg-emerald-900/80 border-emerald-600/80 text-emerald-200'
                    : 'bg-rose-950/80 hover:bg-rose-900/80 border-rose-700/80 text-rose-200'
                }`}
              >
                {primaryLinkCut ? (
                  <>
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>{isFr ? 'Restaurer Lien Primaire' : 'Restore Primary Link'}</span>
                  </>
                ) : (
                  <>
                    <AlertTriangle className="w-3.5 h-3.5" />
                    <span>{isFr ? 'Couper Lien Primaire' : 'Inject Primary Link Cut'}</span>
                  </>
                )}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Mode Sonde Santé' : 'Probe Engine'}
                </label>
                <div className="grid grid-cols-2 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                  {(
                    [
                      { id: 'bfd', label: 'BFD 50ms' },
                      { id: 'tcp_icmp', label: 'TCP/ICMP' },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setProbeMode(opt.id)}
                      className={`py-1 rounded text-[11px] font-mono cursor-pointer transition-colors ${
                        probeMode === opt.id
                          ? 'bg-emerald-950 text-emerald-200 border border-emerald-600/70 font-semibold'
                          : 'text-slate-400 hover:text-slate-200 border border-transparent'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-1">
                <div className="flex justify-between text-[10px] font-mono text-slate-400">
                  <span>PRIMARY RTT</span>
                  <span className="text-slate-200 tabular-nums">{primaryRttMs} ms</span>
                </div>
                <input
                  type="range"
                  min={2}
                  max={60}
                  value={primaryRttMs}
                  disabled={primaryLinkCut}
                  onChange={(e) => setPrimaryRttMs(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
                <div className="text-[10px] font-mono text-slate-500">
                  {isFr ? 'Seuil pré-perte : > 25 ms' : 'Pre-loss threshold: > 25 ms'}
                </div>
              </div>

              <div className="space-y-1">
                <div className="flex justify-between text-[10px] font-mono text-slate-400">
                  <span>PACKET LOSS</span>
                  <span className="text-slate-200 tabular-nums">
                    {primaryLossPct.toFixed(1)} %
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={5}
                  step={0.1}
                  value={primaryLossPct}
                  disabled={primaryLinkCut}
                  onChange={(e) => setPrimaryLossPct(Number(e.target.value))}
                  className="w-full accent-rose-400 cursor-pointer"
                />
                <div className="text-[10px] font-mono text-slate-500">
                  {isFr ? 'Seuil bascule : ≥ 0,5 %' : 'Failover threshold: ≥ 0.5 %'}
                </div>
              </div>
            </div>

            {/* Dual Uplink Visual Cards */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div
                className={`p-3.5 rounded-xl border ${
                  bfdDegraded
                    ? 'bg-rose-950/30 border-rose-700/70'
                    : 'bg-emerald-950/25 border-emerald-600/70'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-slate-100">
                    EU-Paris-CE1 (wg0)
                  </span>
                  <span
                    className={`text-[10px] font-mono font-bold ${
                      bfdDegraded ? 'text-rose-400' : 'text-emerald-400'
                    }`}
                  >
                    {primaryLinkCut ? 'BFD DOWN' : bfdDegraded ? 'DEGRADED' : 'ACTIVE MASTER'}
                  </span>
                </div>
                <div className="mt-2 grid grid-cols-3 gap-2 text-[11px] font-mono tabular-nums">
                  <div>
                    <div className="text-[10px] text-slate-500">LocalPref</div>
                    <div className="text-slate-100 font-bold">{effectiveLocalPrefPrimary}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">RTT</div>
                    <div className="text-slate-100 font-bold">
                      {primaryLinkCut ? '∞' : `${primaryRttMs}ms`}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">CARP</div>
                    <div className="text-slate-100 font-bold">{carpRole}</div>
                  </div>
                </div>
              </div>

              <div
                className={`p-3.5 rounded-xl border ${
                  bfdDegraded
                    ? 'bg-emerald-950/30 border-emerald-600/70'
                    : 'bg-slate-950/70 border-slate-800'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-slate-100">
                    EU-Frankfurt-CE2 (wg1)
                  </span>
                  <span
                    className={`text-[10px] font-mono font-bold ${
                      bfdDegraded ? 'text-emerald-400' : 'text-slate-400'
                    }`}
                  >
                    {bfdDegraded ? 'ACTIVE FAILOVER' : 'HOT STANDBY'}
                  </span>
                </div>
                <div className="mt-2 grid grid-cols-3 gap-2 text-[11px] font-mono tabular-nums">
                  <div>
                    <div className="text-[10px] text-slate-500">LocalPref</div>
                    <div className="text-slate-100 font-bold">{effectiveLocalPrefSecondary}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">RTT</div>
                    <div className="text-slate-100 font-bold">11ms</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">Detect</div>
                    <div className="text-cyan-300 font-bold">{convergenceMs}ms</div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono border-b border-slate-800 pb-2">
              <span className="font-bold text-slate-100 flex items-center gap-1.5">
                <Radio className="w-3.5 h-3.5 text-emerald-400" />
                <span>{isFr ? 'Journal de Convergence BFD/CARP' : 'BFD / CARP Convergence Log'}</span>
              </span>
              <span className="text-cyan-300 text-[10px]">{activeUplink}</span>
            </div>
            <div className="space-y-2 font-mono text-[11px] max-h-64 overflow-y-auto">
              {failoverEvents.map((ev, idx) => (
                <div
                  key={`${ev}-${idx}`}
                  className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 leading-relaxed"
                >
                  {ev}
                </div>
              ))}
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200/90 leading-relaxed">
              {`ztbsd-probed --mode ${probeMode === 'bfd' ? 'bfd' : 'tcp,icmp'} --interval ${
                probeMode === 'bfd' ? '50ms --multiplier 3' : '200ms --threshold 3'
              } --failover-localpref 80 --carp-preempt`}
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* MODULE 5: TELEMETRY IPFIX + SURICATA + ZEEK (JSON/PROTOBUF/GRPC)    */}
      {/* =================================================================== */}
      {activeTab === 'telemetry_ids' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {isFr
                    ? 'Flux Structuré IPFIX, Suricata IPS & Zeek'
                    : 'Structured IPFIX, Suricata IPS & Zeek Stream'}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {isFr
                    ? 'Inspection en ligne Suricata, analyse passive Zeek et métriques IPFIX avec pseudonymisation RGPD / NIS2.'
                    : 'Inline Suricata inspection, passive Zeek protocol analytics, and IPFIX flows with GDPR / NIS2 masking.'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setGdprPseudonymize((v) => !v)}
                className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-mono font-semibold cursor-pointer transition-colors ${
                  gdprPseudonymize
                    ? 'bg-emerald-950/75 border-emerald-600/70 text-emerald-200'
                    : 'bg-amber-950/75 border-amber-600/70 text-amber-200'
                }`}
              >
                {gdprPseudonymize
                  ? isFr
                    ? 'RGPD : IP Masquées'
                    : 'GDPR: IPs Masked'
                  : isFr
                    ? 'Forensique : IP Brutes'
                    : 'Forensic: Raw IPs'}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(['ALL', 'IPFIX', 'SURICATA', 'ZEEK', 'BFD'] as const).map((src) => (
                <button
                  key={src}
                  type="button"
                  onClick={() => setTelemetryFilter(src)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono border cursor-pointer transition-colors ${
                    telemetryFilter === src
                      ? 'bg-cyan-950 text-cyan-200 border-cyan-600/70 font-semibold'
                      : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                  }`}
                >
                  {src}
                </button>
              ))}
            </div>

            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
              {filteredTelemetry.map((rec) => (
                <div
                  key={rec.id}
                  className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <div className="flex items-center gap-2">
                      <span className="text-slate-500 tabular-nums">{rec.tsUtc}</span>
                      <span className="text-cyan-300 font-bold">[{rec.source}]</span>
                      <span
                        className={`font-bold ${
                          rec.severity === 'CRITICAL'
                            ? 'text-rose-400'
                            : rec.severity === 'HIGH'
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }`}
                      >
                        {rec.severity}
                      </span>
                    </div>
                    <span className="text-slate-400 tabular-nums">
                      {gdprPseudonymize ? pseudonymizeIp(rec.srcIp) : rec.srcIp} → {rec.dstIp} ({rec.proto})
                    </span>
                  </div>
                  <div className="text-xs text-slate-200">
                    {isFr ? rec.summaryFr : rec.summaryEn}
                  </div>
                  <pre className="text-[10px] font-mono text-slate-400 bg-slate-900/70 rounded p-2 overflow-x-auto">
                    {JSON.stringify(
                      {
                        ...rec.rawPayload,
                        src_ip: gdprPseudonymize ? pseudonymizeIp(rec.srcIp) : rec.srcIp,
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              ))}
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3.5">
            <div className="space-y-1.5">
              <div className="text-xs font-mono font-bold text-slate-100">
                {isFr ? 'Transport Collecteur Télémétrie' : 'Telemetry Collector Transport'}
              </div>
              <div className="grid grid-cols-3 gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                {(
                  [
                    { id: 'grpc_protobuf', label: 'gRPC + Protobuf' },
                    { id: 'syslog_tls', label: 'Syslog TLS' },
                    { id: 'http2_json', label: 'HTTP/2 JSON' },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTelemetryTransport(t.id)}
                    className={`py-1.5 rounded text-[11px] font-mono cursor-pointer transition-colors ${
                      telemetryTransport === t.id
                        ? 'bg-cyan-950 text-cyan-200 border border-cyan-600/70 font-semibold'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono text-slate-300">ztbsd-telemetryd CLI</span>
              <button
                type="button"
                onClick={() => handleCopy('telemetry', generatedTelemetryCmd)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'telemetry' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isFr ? 'Copier' : 'Copy'}</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200/95 overflow-x-auto leading-relaxed">
              {generatedTelemetryCmd}
            </pre>

            <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 space-y-1 text-[11px] text-slate-300">
              <div className="font-mono font-bold text-emerald-300">
                {isFr ? 'Conformité NIS2 Art. 21 & RGPD Art. 32' : 'NIS2 Art. 21 & GDPR Art. 32 Posture'}
              </div>
              <p className="text-slate-400 leading-relaxed">
                {isFr
                  ? 'Scellement SHA-256 Merkle des journaux IPFIX/Suricata/Zeek, pseudonymisation IP européenne rotative 24h et notification précoce 24h / 72h.'
                  : 'SHA-256 Merkle log sealing across IPFIX/Suricata/Zeek, 24h rotating EU IP pseudonymization, and 24h/72h NIS2 reporting alignment.'}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
