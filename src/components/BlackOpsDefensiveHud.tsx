import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  EyeOff,
  Lock,
  Radio,
  Shield,
  ShieldAlert,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useI18n } from '../i18n/translations';
import {
  buildTriTeamBriefFromIoc,
  publishIocToTriTeams,
} from '../utils/triTeamThreatSync';
import { resolveFrameworkCrosswalk } from '../data/mitreNistEbiosCatalog';
import {
  BlackOpsTacticalVisualEngine,
  BlackOpsVisualDecoy,
  BlackOpsVisualSinkholeEntry,
} from './BlackOpsTacticalVisualEngine';

export type EmconPosture =
  | 'ACTIVE_REJECT'
  | 'COVERT_SILENT_DROP'
  | 'HONEY_SINKHOLE'
  | 'DECEPTIVE_TARPIT';

interface BlackOpsMissionEvent {
  id: string;
  utc: string;
  action: string;
  digest: string;
  tone: 'emerald' | 'amber' | 'rose' | 'cyan';
}

interface CanaryDecoy {
  id: string;
  codeName: string;
  enName: string;
  frName: string;
  endpoint: string;
  engageId: string;
  mitreTactic: string;
  targetSector: string;
  armed: boolean;
  tripwireHits: number;
  lastHitUtc: string | null;
  simulatedActor: string;
  simulatedIpPrefix: string;
  simulatedAsn: string;
  simulatedCountry: string;
  simulatedCountryCode: string;
  simulatedCity: string;
  simulatedLat: number;
  simulatedLng: number;
}

const INITIAL_CANARY_DECOYS: CanaryDecoy[] = [
  {
    id: 'DEC-EDGE-01',
    codeName: 'MIRAGE-GATE',
    enName: 'Decoy Edge PAN-OS / FortiGate Admin Portal',
    frName: 'Portail Admin Leurre PAN-OS / FortiGate',
    endpoint: '198.18.0.44:8443/sslvpn',
    engageId: 'MITRE Engage EAC0013 · Decoy Systems',
    mitreTactic: 'TA0001 · Initial Access (T1190)',
    targetSector: 'Perimeter Firewalls & Edge VPN Gateways',
    armed: true,
    tripwireHits: 3,
    lastHitUtc: '2026-12-16T05:12:08Z',
    simulatedActor: 'APT28 (Fancy Bear)',
    simulatedIpPrefix: '185.220.101',
    simulatedAsn: 'AS49505 Selectel Bulletproof Transit',
    simulatedCountry: 'Russia',
    simulatedCountryCode: 'RU',
    simulatedCity: 'Moscow',
    simulatedLat: 55.7558,
    simulatedLng: 37.6173,
  },
  {
    id: 'DEC-PAM-02',
    codeName: 'GHOST-KEY',
    enName: 'Canary Break-Glass OIDC / Vault Credential',
    frName: 'Jeton Canari OIDC / Coffre Break-Glass',
    endpoint: 'svc-breakglass-canary@vault.internal',
    engageId: 'MITRE Engage EAC0015 · Honey Credentials',
    mitreTactic: 'TA0006 · Credential Access (T1552)',
    targetSector: 'IAM / Privileged Access & Cloud Control Plane',
    armed: true,
    tripwireHits: 1,
    lastHitUtc: '2026-12-16T04:41:19Z',
    simulatedActor: 'APT29 (Cozy Bear)',
    simulatedIpPrefix: '91.219.236',
    simulatedAsn: 'AS202425 Sovereign Transit Relay',
    simulatedCountry: 'Russia',
    simulatedCountryCode: 'RU',
    simulatedCity: 'St. Petersburg',
    simulatedLat: 59.9343,
    simulatedLng: 30.3351,
  },
  {
    id: 'DEC-OT-03',
    codeName: 'PHANTOM-PLC',
    enName: 'Decoy Purdue L2 Modbus/TCP SCADA Honeypot',
    frName: 'Honeypot SCADA Modbus/TCP Niveau Purdue L2',
    endpoint: '198.18.2.10:502/modbus-tcp',
    engageId: 'MITRE Engage EAC0013 · OT Cyber Deception',
    mitreTactic: 'TA0107 · Impair Process Control (T0855)',
    targetSector: 'Critical OT / Energy Substation SCADA',
    armed: true,
    tripwireHits: 2,
    lastHitUtc: '2026-12-16T03:58:44Z',
    simulatedActor: 'Sandworm (Unit 74455)',
    simulatedIpPrefix: '45.142.120',
    simulatedAsn: 'AS44477 Stark Industries Relay',
    simulatedCountry: 'Russia',
    simulatedCountryCode: 'RU',
    simulatedCity: 'Moscow',
    simulatedLat: 55.7558,
    simulatedLng: 37.6173,
  },
  {
    id: 'DEC-DNS-04',
    codeName: 'BLACK-MIRROR',
    enName: 'Canary DNS TXT Exfiltration Sinkhole Trap',
    frName: 'Piège Sinkhole Exfiltration DNS TXT Canari',
    endpoint: 'exfil-canary.aegis.sinkhole:53/udp',
    engageId: 'MITRE Engage EAC0016 · Network Manipulation',
    mitreTactic: 'TA0010 · Exfiltration (T1048.003)',
    targetSector: 'Core DNS & Subsea Backbone Telemetry',
    armed: true,
    tripwireHits: 4,
    lastHitUtc: '2026-12-16T05:29:51Z',
    simulatedActor: 'APT32 (OceanLotus)',
    simulatedIpPrefix: '103.149.86',
    simulatedAsn: 'AS135905 VNPT High-Risk Relay',
    simulatedCountry: 'Vietnam',
    simulatedCountryCode: 'VN',
    simulatedCity: 'Ho Chi Minh City',
    simulatedLat: 10.8231,
    simulatedLng: 106.6297,
  },
];

function computeChainOfCustodyHash(seed: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  let h3 = 0x9e3779b9;
  let h4 = 0x85ebca6b;
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
    h3 = Math.imul(h3 ^ (ch + i), 2246822519);
    h4 = Math.imul(h4 ^ (ch * 3 + i), 3266489917);
  }
  return [h1, h2, h3, h4]
    .map((n) => (n >>> 0).toString(16).padStart(8, '0'))
    .join('')
    .toUpperCase();
}

export interface BlackOpsDefensiveHudProps {
  allIocs: ThreatIntelIoc[];
  filteredIocs: ThreatIntelIoc[];
  shadowSinkholedIds: Set<string>;
  onToggleShadowSinkhole: (ioc: ThreatIntelIoc) => void;
  onBatchSinkholeCriticalHigh: (iocsToSinkhole: ThreatIntelIoc[]) => void;
  onClearAllSinkholes: () => void;
  onTriggerDeceptionIoc: (ioc: ThreatIntelIoc) => void;
  onClose?: () => void;
}

export const BlackOpsDefensiveHud: React.FC<BlackOpsDefensiveHudProps> = ({
  allIocs,
  filteredIocs,
  shadowSinkholedIds,
  onToggleShadowSinkhole,
  onBatchSinkholeCriticalHigh,
  onClearAllSinkholes,
  onTriggerDeceptionIoc,
  onClose,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [emconPosture, setEmconPosture] = useState<EmconPosture>('COVERT_SILENT_DROP');
  const [firewallEngine, setFirewallEngine] = useState<'openbsd_pf' | 'freebsd_ipfw' | 'linux_nftables'>('openbsd_pf');
  const [decoys, setDecoys] = useState<CanaryDecoy[]>(INITIAL_CANARY_DECOYS);
  const [passiveSpanVaultArmed, setPassiveSpanVaultArmed] = useState<boolean>(true);
  const [showVisualEngine, setShowVisualEngine] = useState<boolean>(true);
  const [tripTick, setTripTick] = useState<number>(0);
  const [copiedRule, setCopiedRule] = useState<boolean>(false);
  const [exportedDossierNotice, setExportedDossierNotice] = useState<string | null>(null);
  const [lastTripwireAlert, setLastTripwireAlert] = useState<string | null>(null);
  const [missionEvents, setMissionEvents] = useState<BlackOpsMissionEvent[]>([
    {
      id: 'BO-INIT-1',
      utc: new Date().toISOString().slice(11, 19) + 'Z',
      action: isFr
        ? 'Initialisation EMCON Drop Silencieux & 4 leurres MITRE Engage armés'
        : 'Initialized EMCON Silent-Drop & armed 4 MITRE Engage canary decoys',
      digest: computeChainOfCustodyHash('BO-INIT-1').slice(0, 12),
      tone: 'emerald',
    },
  ]);

  const appendMissionEvent = (
    action: string,
    tone: BlackOpsMissionEvent['tone'] = 'emerald'
  ) => {
    const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
    setMissionEvents((prev) => [
      {
        id: `BO-${Date.now().toString(36).toUpperCase()}`,
        utc: nowUtc,
        action,
        digest: computeChainOfCustodyHash(`${nowUtc}|${action}`).slice(0, 12),
        tone,
      },
      ...prev.slice(0, 5),
    ]);
  };

  const copiedRuleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const tripwireTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const dossierTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copiedRuleTimerRef.current) clearTimeout(copiedRuleTimerRef.current);
      if (tripwireTimerRef.current) clearTimeout(tripwireTimerRef.current);
      if (dossierTimerRef.current) clearTimeout(dossierTimerRef.current);
    };
  }, []);

  const sinkholedIocs = useMemo(
    () => allIocs.filter((ioc) => shadowSinkholedIds.has(ioc.id)),
    [allIocs, shadowSinkholedIds]
  );

  const filteredCriticalHighCandidates = useMemo(
    () =>
      filteredIocs.filter(
        (ioc) =>
          (ioc.severity === 'critical' || ioc.severity === 'high') &&
          !shadowSinkholedIds.has(ioc.id)
      ),
    [filteredIocs, shadowSinkholedIds]
  );

  const totalTripwireHits = useMemo(
    () => decoys.reduce((acc, d) => acc + d.tripwireHits, 0),
    [decoys]
  );

  const armedDecoysCount = useMemo(
    () => decoys.filter((d) => d.armed).length,
    [decoys]
  );

  const sinkholeIpTargets = useMemo(
    () =>
      sinkholedIocs
        .filter((i) => i.type === 'IPv4' || i.type === 'CIDR')
        .map((i) => i.indicatorValue)
        .slice(0, 6),
    [sinkholedIocs]
  );

  const sinkholeNonIpCount = useMemo(
    () => sinkholedIocs.filter((i) => i.type !== 'IPv4' && i.type !== 'CIDR').length,
    [sinkholedIocs]
  );

  const generatedFirewallRule = useMemo(() => {
    const hasIpTargets = sinkholeIpTargets.length > 0;
    const ipList = sinkholeIpTargets.join(', ');
    const nonIpNote =
      sinkholeNonIpCount > 0
        ? isFr
          ? `# + ${sinkholeNonIpCount} indicateur(s) Domaine/Hash/CVE en surveillance DNS/EDR sinkhole`
          : `# + ${sinkholeNonIpCount} Domain/Hash/CVE indicator(s) staged for DNS/EDR sinkhole`
        : null;

    if (!hasIpTargets) {
      const emptyHeader =
        firewallEngine === 'openbsd_pf'
          ? isFr
            ? '# OpenBSD PF — File IPv4/CIDR vide (ajoutez des IOC réseau pour alimenter la table)'
            : '# OpenBSD PF — IPv4/CIDR queue empty (stage network IOCs to populate table)'
          : firewallEngine === 'freebsd_ipfw'
            ? isFr
              ? '# FreeBSD IPFW — Table(66) vide (ajoutez des IOC réseau pour alimenter le filtrage)'
              : '# FreeBSD IPFW — table(66) empty (stage network IOCs to populate covert table)'
            : isFr
              ? '# Linux nftables — File IPv4/CIDR vide (ajoutez des IOC réseau pour alimenter le set)'
              : '# Linux nftables — IPv4/CIDR queue empty (stage network IOCs to populate set)';
      return [
        emptyHeader,
        ...(nonIpNote ? [nonIpNote] : []),
        firewallEngine === 'openbsd_pf'
          ? 'table <blackops_c2_sinkhole> persist { }'
          : firewallEngine === 'freebsd_ipfw'
            ? 'ipfw table 66 create type addr'
            : 'nft add set inet blackops c2_sinkhole { type ipv4_addr; flags timeout; }',
      ].join('\n');
    }

    if (firewallEngine === 'openbsd_pf') {
      if (emconPosture === 'HONEY_SINKHOLE') {
        return [
          `# OpenBSD PF — Covert Honey-Sinkhole Redirection (RFC 2544 Telemetry Trap)`,
          `table <blackops_c2_sinkhole> persist { ${ipList} }`,
          `match in quick on $ext_if proto { tcp udp } from <blackops_c2_sinkhole> rdr-to 198.18.0.66 tag BLACKOPS_TRAP`,
          `pass in quick on $ext_if tagged BLACKOPS_TRAP keep state (max-src-conn 16, overload <blackops_worm_pcap>)`,
          ...(nonIpNote ? [nonIpNote] : []),
        ].join('\n');
      }
      if (emconPosture === 'DECEPTIVE_TARPIT') {
        return [
          `# OpenBSD PF — Deceptive TCP Window-Zero Tarpit & Rate Exhaustion`,
          `table <blackops_tarpit> persist { ${ipList} }`,
          `pass in quick on $ext_if proto tcp from <blackops_tarpit> to any flags S/SA synproxy state \\`,
          `  (max-src-conn 4, max-src-conn-rate 2/30, overload <blackops_worm_pcap>) rdr-to 198.18.0.66 port 6666`,
          ...(nonIpNote ? [nonIpNote] : []),
        ].join('\n');
      }
      if (emconPosture === 'COVERT_SILENT_DROP') {
        return [
          `# OpenBSD PF — EMCON Silent-Drop (Zero TCP-RST / Zero ICMP Reflection)`,
          `set block-policy drop`,
          `table <blackops_silent_drop> persist { ${ipList} }`,
          `block drop in quick on $ext_if from <blackops_silent_drop> to any`,
          `block drop out quick on $ext_if from any to <blackops_silent_drop>`,
          ...(nonIpNote ? [nonIpNote] : []),
        ].join('\n');
      }
      return [
        `# OpenBSD PF — Standard Active Reject Enforcement`,
        `table <perimeter_active_reject> persist { ${ipList} }`,
        `block return in quick on $ext_if from <perimeter_active_reject> to any`,
        ...(nonIpNote ? [nonIpNote] : []),
      ].join('\n');
    }

    if (firewallEngine === 'freebsd_ipfw') {
      const addLines = sinkholeIpTargets.map((ip) => `ipfw table 66 add ${ip}`).join('\n');
      if (emconPosture === 'HONEY_SINKHOLE') {
        return [
          `# FreeBSD IPFW — Covert Honey-Sinkhole Redirection (198.18.0.66)`,
          addLines,
          `ipfw add 00660 fwd 198.18.0.66,443 tcp from "table(66)" to any in via vtnet0`,
          ...(nonIpNote ? [nonIpNote] : []),
        ].join('\n');
      }
      if (emconPosture === 'DECEPTIVE_TARPIT') {
        return [
          `# FreeBSD IPFW + dummynet — Viscous Deceptive Tarpit (8 Kbit/s, 1400ms delay)`,
          addLines,
          `ipfw pipe 66 config bw 8Kbit/s delay 1400ms plr 0.15`,
          `ipfw add 00662 pipe 66 ip from "table(66)" to any in via vtnet0`,
          ...(nonIpNote ? [nonIpNote] : []),
        ].join('\n');
      }
      if (emconPosture === 'COVERT_SILENT_DROP') {
        return [
          `# FreeBSD IPFW — EMCON Silent-Drop (Zero ICMP/RST Reflection)`,
          addLines,
          `ipfw add 00660 deny ip from "table(66)" to any in via vtnet0`,
          ...(nonIpNote ? [nonIpNote] : []),
        ].join('\n');
      }
      return [
        `# FreeBSD IPFW — Standard Active Reset`,
        addLines,
        `ipfw add 00660 reset tcp from "table(66)" to any in via vtnet0`,
        ...(nonIpNote ? [nonIpNote] : []),
      ].join('\n');
    }

    if (emconPosture === 'HONEY_SINKHOLE') {
      return [
        `# Linux nftables — Covert C2 DNAT Honey-Sinkhole (198.18.0.66)`,
        `nft add set inet blackops c2_sinkhole { type ipv4_addr; flags timeout; }`,
        `nft add element inet blackops c2_sinkhole { ${ipList} }`,
        `nft add rule ip nat prerouting ip saddr @c2_sinkhole meta mark set 0x66 dnat to 198.18.0.66`,
        ...(nonIpNote ? [nonIpNote] : []),
      ].join('\n');
    }
    if (emconPosture === 'DECEPTIVE_TARPIT') {
      return [
        `# Linux nftables + xt_TARPIT — Deceptive TCP Window-Zero Tarpit`,
        `nft add set inet blackops tarpit_hosts { type ipv4_addr; flags timeout; }`,
        `nft add element inet blackops tarpit_hosts { ${ipList} }`,
        `nft add rule inet blackops ingress ip saddr @tarpit_hosts tcp flags syn limit rate 1/minute meta mark set 0x6666 accept`,
        `nft add rule inet blackops ingress ip saddr @tarpit_hosts counter drop`,
        ...(nonIpNote ? [nonIpNote] : []),
      ].join('\n');
    }
    if (emconPosture === 'COVERT_SILENT_DROP') {
      return [
        `# Linux nftables — EMCON Black-Hole Silent Drop (No ICMP/RST Leakage)`,
        `nft add set inet blackops silent_drop { type ipv4_addr; flags interval; }`,
        `nft add element inet blackops silent_drop { ${ipList} }`,
        `nft add rule inet blackops ingress ip saddr @silent_drop counter drop`,
        ...(nonIpNote ? [nonIpNote] : []),
      ].join('\n');
    }
    return [
      `# Linux nftables — Standard Active Reject`,
      `nft add rule inet filter input ip saddr { ${ipList} } counter reject with tcp reset`,
      ...(nonIpNote ? [nonIpNote] : []),
    ].join('\n');
  }, [emconPosture, firewallEngine, isFr, sinkholeIpTargets, sinkholeNonIpCount]);

  const visualDecoys: BlackOpsVisualDecoy[] = useMemo(
    () =>
      decoys.map((d) => ({
        id: d.id,
        codename: d.codeName,
        protocol: isFr ? d.frName : d.enName,
        lureEndpoint: d.endpoint,
        mitreEngage: d.engageId,
        status: d.tripwireHits > 2 ? 'TRIPPED' : 'ARMED',
        tripsCount: d.tripwireHits,
      })),
    [decoys, isFr]
  );

  const visualSinkholeEntries: BlackOpsVisualSinkholeEntry[] = useMemo(
    () =>
      sinkholedIocs.map((ioc) => ({
        id: ioc.id,
        indicator: ioc.indicatorValue,
        asn: ioc.geolocation?.asn?.split(' ')[0] || 'AS-EXT',
        severity: ioc.severity,
        sinkholeIp: '198.18.0.66',
        capturedAt: ioc.lastUpdated,
      })),
    [sinkholedIocs]
  );

  const custodyHash = useMemo(
    () =>
      computeChainOfCustodyHash(
        `${emconPosture}|${sinkholedIocs.map((i) => i.id).join(',')}|${totalTripwireHits}|${passiveSpanVaultArmed ? 'SPAN1' : 'SPAN0'}`
      ),
    [emconPosture, sinkholedIocs, totalTripwireHits, passiveSpanVaultArmed]
  );

  const handleCopyRule = () => {
    navigator.clipboard?.writeText(generatedFirewallRule).catch(() => {});
    setCopiedRule(true);
    if (copiedRuleTimerRef.current) clearTimeout(copiedRuleTimerRef.current);
    copiedRuleTimerRef.current = setTimeout(() => setCopiedRule(false), 1800);
  };

  const handleToggleDecoyArm = (decoyId: string) => {
    setDecoys((prev) =>
      prev.map((d) => (d.id === decoyId ? { ...d, armed: !d.armed } : d))
    );
  };

  const handleSimulateTripwire = (decoy: CanaryDecoy) => {
    const nowIso = new Date().toISOString();
    const octet = Math.floor(20 + Math.random() * 210);
    const indicatorIp = `${decoy.simulatedIpPrefix}.${octet}`;
    const newIoc: ThreatIntelIoc = {
      id: `BLACKOPS-TRAP-${Date.now().toString(36).toUpperCase()}`,
      indicatorValue: indicatorIp,
      type: 'IPv4',
      feedSource: 'MISP CIRCL',
      threatActor: decoy.simulatedActor,
      severity: 'critical',
      confidenceScore: 99,
      targetSector: decoy.targetSector,
      mitreTactic: decoy.mitreTactic,
      cveReferences: ['CVE-2026-21409'],
      description: isFr
        ? `Déclenchement piège défensif ${decoy.codeName} (${decoy.endpoint}) · ${decoy.engageId}. Trafic redirigé silencieusement vers le sinkhole télémétrique 198.18.0.66 et capturé dans le coffre PCAP WORM.`
        : `Defensive deception tripwire triggered on ${decoy.codeName} (${decoy.endpoint}) · ${decoy.engageId}. Hostile beacon silently diverted to telemetry sinkhole 198.18.0.66 and sealed in WORM PCAP vault.`,
      firstSeen: nowIso,
      lastUpdated: isFr ? 'À l’instant · Piège Black Ops' : 'Just now · Black Ops Tripwire',
      geolocation: {
        lat: decoy.simulatedLat,
        lng: decoy.simulatedLng,
        city: decoy.simulatedCity,
        country: decoy.simulatedCountry,
        countryCode: decoy.simulatedCountryCode,
        asn: decoy.simulatedAsn,
        elevationMeters: 120,
      },
    };

    setDecoys((prev) =>
      prev.map((d) =>
        d.id === decoy.id
          ? { ...d, armed: true, tripwireHits: d.tripwireHits + 1, lastHitUtc: nowIso }
          : d
      )
    );

    onTriggerDeceptionIoc(newIoc);
    const brief = buildTriTeamBriefFromIoc(newIoc, {
      autoSynced: true,
      countryLabel: decoy.simulatedCountry,
      countryCode: decoy.simulatedCountryCode,
      asnLabel: decoy.simulatedAsn,
    });
    publishIocToTriTeams(brief);

    setTripTick((n) => n + 1);
    appendMissionEvent(
      isFr
        ? `Piège ${decoy.codeName} déclenché par ${indicatorIp} (${decoy.simulatedActor}) → 198.18.0.66`
        : `Canary ${decoy.codeName} tripped by ${indicatorIp} (${decoy.simulatedActor}) → 198.18.0.66`,
      'rose'
    );

    setLastTripwireAlert(
      isFr
        ? `${decoy.codeName} déclenché (${indicatorIp}) · IOC critique injecté & synchronisé Red/Blue/Purple`
        : `${decoy.codeName} tripped (${indicatorIp}) · Critical IOC injected & synced to Red/Blue/Purple`
    );
    if (tripwireTimerRef.current) clearTimeout(tripwireTimerRef.current);
    tripwireTimerRef.current = setTimeout(() => setLastTripwireAlert(null), 5000);
  };

  const handleExportForensicDossier = () => {
    const nowIso = new Date().toISOString();
    const dossier = {
      classification: isFr
        ? 'TLP:AMBER+STRICT // DOSSIER DÉFENSE ACTIVE BLACK OPS'
        : 'TLP:AMBER+STRICT // DEFENSIVE ACTIVE DEFENSE DOSSIER',
      generatedAtUtc: nowIso,
      chainOfCustodySha256: custodyHash,
      emconPosture,
      passiveSpanWormVaultArmed: passiveSpanVaultArmed,
      governanceAlignment: {
        mitreEngage: decoys.map((d) => ({
          id: d.id,
          codeName: d.codeName,
          engageActivity: d.engageId,
          armed: d.armed,
          tripwireHits: d.tripwireHits,
          lastHitUtc: d.lastHitUtc,
        })),
        nistCsf20: ['DE.CM-01', 'RS.MI-01', 'PR.IR-01'],
        nistSp80053: ['SC-7', 'SI-4', 'SC-26 (Decoys)', 'AU-9 (WORM Audit)'],
        anssiEbiosRm: isFr
          ? ['Atelier 3 · Scénarios Stratégiques', 'Atelier 4 · Scénarios Opérationnels', 'Atelier 5 · Traitement du Risque']
          : ['Workshop 3 · Strategic Scenarios', 'Workshop 4 · Operational Scenarios', 'Workshop 5 · Risk Treatment'],
      },
      shadowSinkholedIndicators: sinkholedIocs.map((ioc) => ({
        id: ioc.id,
        indicator: ioc.indicatorValue,
        type: ioc.type,
        severity: ioc.severity,
        threatActor: ioc.threatActor,
        asn: ioc.geolocation?.asn || (isFr ? 'Inconnu' : 'Unknown'),
        country: ioc.geolocation?.country || (isFr ? 'Inconnu' : 'Unknown'),
        mitreTactic: ioc.mitreTactic,
        frameworkCrosswalk: resolveFrameworkCrosswalk(
          ioc.mitreTactic,
          ioc.targetSector,
          ioc.type,
          isFr ? 'fr' : 'en'
        ),
        sinkholeDestination: '198.18.0.66/32',
      })),
      enforcedRulesetPreview: {
        engine: firewallEngine,
        snippet: generatedFirewallRule,
      },
    };

    const jsonText = JSON.stringify(dossier, null, 2);
    try {
      const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `aegiscore-blackops-defensive-dossier-${nowIso.slice(0, 10)}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    } catch {
      navigator.clipboard?.writeText(jsonText).catch(() => {});
    }

    setExportedDossierNotice(
      isFr
        ? `Dossier WORM exporté · SHA-256 ${custodyHash.slice(0, 12)}`
        : `WORM Dossier exported · SHA-256 ${custodyHash.slice(0, 12)}`
    );
    if (dossierTimerRef.current) clearTimeout(dossierTimerRef.current);
    dossierTimerRef.current = setTimeout(() => setExportedDossierNotice(null), 4000);
  };

  return (
    <section
      data-testid="black-ops-defensive-hud"
      aria-label={isFr ? 'Console Défensive Black Ops & Déception Active' : 'Black Ops Active Defense & Cyber Deception Console'}
      className="bg-slate-950/95 border border-emerald-800/70 rounded-xl p-4 sm:p-5 space-y-4 shadow-lg"
    >
      {/* Header Strip */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800/90">
        <div className="flex items-start gap-3">
          <div className="p-2 rounded-lg bg-emerald-950/80 border border-emerald-700/80 text-emerald-400 shrink-0">
            <EyeOff className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm sm:text-base font-bold text-slate-100 tracking-tight">
                {isFr
                  ? 'BLACK OPS · Défense Active, Déception MITRE Engage & Sinkhole Furtif'
                  : 'BLACK OPS · Active Defense, MITRE Engage Deception & Covert Sinkhole'}
              </h2>
              <span className="font-mono text-[10px] font-bold px-2 py-0.5 rounded bg-emerald-950/90 text-emerald-300 border border-emerald-700/80">
                {emconPosture === 'COVERT_SILENT_DROP'
                  ? isFr
                    ? 'EMCON · DROP SILENCIEUX'
                    : 'EMCON · SILENT DROP'
                  : emconPosture === 'HONEY_SINKHOLE'
                    ? isFr
                      ? 'EMCON · SINKHOLE FURTIF'
                      : 'EMCON · HONEY-SINKHOLE'
                    : emconPosture === 'DECEPTIVE_TARPIT'
                      ? isFr
                        ? 'EMCON · TARPIT TCP WIN=0'
                        : 'EMCON · DECEPTIVE TARPIT'
                      : isFr
                        ? 'STANDARD · REJET ACTIF'
                        : 'STANDARD · ACTIVE REJECT'}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              {isFr
                ? 'Opérations défensives couvertes conformes MITRE Engage, NIST CSF 2.0 (DE.CM / RS.MI), SP 800-53 (SC-26) et ANSSI EBIOS-RM : filtrage silencieux sans fuite TCP/ICMP, tarpit TCP, leurres canaris et capture PCAP WORM hors bande.'
                : 'Covert defensive operations aligned with MITRE Engage, NIST CSF 2.0 (DE.CM / RS.MI), SP 800-53 (SC-26), and ANSSI EBIOS-RM: zero-leakage silent drop, deceptive TCP tarpit, canary decoys, and out-of-band WORM PCAP evidence capture.'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => setShowVisualEngine((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors cursor-pointer whitespace-nowrap ${
              showVisualEngine
                ? 'bg-emerald-950/80 border-emerald-600/80 text-emerald-200 font-semibold'
                : 'bg-slate-900 border-slate-700 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            <span>{showVisualEngine ? (isFr ? 'Radar Visuel ON' : 'Tactical Radar ON') : (isFr ? 'Afficher Radar' : 'Show Radar')}</span>
          </button>
          <button
            type="button"
            data-testid="blackops-export-dossier-btn"
            onClick={() => {
              handleExportForensicDossier();
              appendMissionEvent(
                isFr
                  ? `Dossier forensique WORM JSON exporté (SHA-256 ${custodyHash.slice(0, 12)})`
                  : `Exported WORM JSON forensic dossier (SHA-256 ${custodyHash.slice(0, 12)})`,
                'cyan'
              );
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-emerald-700/80 text-emerald-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isFr ? 'Exporter Dossier WORM JSON' : 'Export WORM Dossier JSON'}</span>
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap"
            >
              {isFr ? 'Masquer' : 'Hide'}
            </button>
          )}
        </div>
      </div>

      {/* Covert Operations One-Click Playbook Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-slate-900/80 border border-slate-800 font-mono text-[11px]">
        <span className="text-slate-400">
          {isFr ? 'Playbooks Black Ops 1-Clic :' : 'One-Click Black Ops Playbooks:'}
        </span>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              setDecoys((prev) => prev.map((d) => ({ ...d, armed: true })));
              setTripTick((n) => n + 1);
              appendMissionEvent(
                isFr ? 'Armement simultané des 4 leurres MITRE Engage' : 'Armed all 4 MITRE Engage canary decoys',
                'amber'
              );
            }}
            className="px-2.5 py-1 rounded bg-amber-950/70 hover:bg-amber-900/70 border border-amber-700/70 text-amber-200 cursor-pointer whitespace-nowrap"
          >
            {isFr ? 'Armer 4 Canaris' : 'Arm All 4 Canaries'}
          </button>
          <button
            type="button"
            onClick={() => {
              setEmconPosture('DECEPTIVE_TARPIT');
              appendMissionEvent(
                isFr ? 'Bascule périmètre vers Tarpit TCP Window-Zero' : 'Switched perimeter posture to Deceptive TCP Tarpit',
                'amber'
              );
            }}
            className="px-2.5 py-1 rounded bg-purple-950/70 hover:bg-purple-900/70 border border-purple-700/70 text-purple-200 cursor-pointer whitespace-nowrap"
          >
            {isFr ? 'Activer Tarpit TCP' : 'Engage TCP Tarpit'}
          </button>
          <button
            type="button"
            onClick={() => {
              setEmconPosture('COVERT_SILENT_DROP');
              setPassiveSpanVaultArmed(true);
              appendMissionEvent(
                isFr ? 'Verrouillage EMCON Drop Silencieux + Coffre PCAP WORM' : 'Locked EMCON Silent-Drop + WORM PCAP Vault',
                'emerald'
              );
            }}
            className="px-2.5 py-1 rounded bg-emerald-950/70 hover:bg-emerald-900/70 border border-emerald-700/70 text-emerald-200 cursor-pointer whitespace-nowrap"
          >
            {isFr ? 'Verrou EMCON Zéro-Fuite' : 'Lock Zero-Leak EMCON'}
          </button>
        </div>
      </div>

      {/* Live 3-Lens Black Ops Visual Graphics Engine (Radar + MITRE Engage Mesh + EMCON Scope) */}
      {showVisualEngine && (
        <BlackOpsTacticalVisualEngine
          emconPosture={emconPosture}
          decoys={visualDecoys}
          sinkholedEntries={visualSinkholeEntries}
          wormCustodyEnabled={passiveSpanVaultArmed}
          lastTripTick={tripTick}
          compact
          onTriggerPulse={() => {
            appendMissionEvent(
              isFr ? 'Impulsion radar de vérification tripwire déclenchée' : 'Manual radar tripwire verification pulse fired',
              'cyan'
            );
          }}
        />
      )}

      {/* Live Alerts Strip */}
      {(lastTripwireAlert || exportedDossierNotice) && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg border font-mono text-xs ${
            lastTripwireAlert
              ? 'bg-rose-950/60 border-rose-700/80 text-rose-200'
              : 'bg-emerald-950/60 border-emerald-700/80 text-emerald-200'
          }`}
        >
          <div className="flex items-center gap-2">
            <Radio
              className={`w-3.5 h-3.5 animate-pulse shrink-0 ${
                lastTripwireAlert ? 'text-rose-400' : 'text-emerald-400'
              }`}
            />
            <span>{lastTripwireAlert || exportedDossierNotice}</span>
          </div>
          <span
            className={`text-[10px] font-semibold ${
              lastTripwireAlert ? 'text-rose-300' : 'text-emerald-300'
            }`}
          >
            {lastTripwireAlert
              ? isFr
                ? 'SYNC RED / BLUE / PURPLE'
                : 'RED / BLUE / PURPLE SYNCED'
              : isFr
                ? 'SCELLÉ WORM SHA-256'
                : 'WORM SHA-256 SEALED'}
          </span>
        </div>
      )}

      {/* Main 3-Column Tactical Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Column 1: EMCON Posture & Silent-Drop / Sinkhole Rule Engine (4 cols) */}
        <div className="xl:col-span-4 bg-slate-900/75 border border-slate-800 rounded-xl p-3.5 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-emerald-300">
                <Shield className="w-3.5 h-3.5" />
                <span>{isFr ? 'Posture Périmètre EMCON' : 'EMCON Perimeter Posture'}</span>
              </div>
              <div className="inline-flex rounded-md bg-slate-950 border border-slate-800 p-0.5 text-[10px] font-mono">
                <button
                  type="button"
                  onClick={() => setFirewallEngine('openbsd_pf')}
                  className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                    firewallEngine === 'openbsd_pf'
                      ? 'bg-emerald-950 text-emerald-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  OpenBSD PF
                </button>
                <button
                  type="button"
                  onClick={() => setFirewallEngine('freebsd_ipfw')}
                  className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                    firewallEngine === 'freebsd_ipfw'
                      ? 'bg-emerald-950 text-emerald-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  FreeBSD IPFW
                </button>
                <button
                  type="button"
                  onClick={() => setFirewallEngine('linux_nftables')}
                  className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                    firewallEngine === 'linux_nftables'
                      ? 'bg-emerald-950 text-emerald-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  nftables
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-1.5 font-mono text-[11px]">
              {(
                [
                  {
                    id: 'COVERT_SILENT_DROP' as EmconPosture,
                    label: isFr ? 'EMCON · Drop Silencieux (Zéro RST/ICMP)' : 'EMCON · Silent Drop (Zero RST/ICMP)',
                    desc: isFr
                      ? 'Absorbe les paquets sans signaler la présence du pare-feu.'
                      : 'Absorbs hostile probes silently without leaking perimeter fingerprint.',
                  },
                  {
                    id: 'HONEY_SINKHOLE' as EmconPosture,
                    label: isFr ? 'Sinkhole Furtif C2 (198.18.0.66)' : 'Covert C2 Honey-Sinkhole (198.18.0.66)',
                    desc: isFr
                      ? 'Redirige secrètement les balises C2 vers la sonde forensique isolée.'
                      : 'Transparently diverts C2 beacons to isolated telemetry trap.',
                  },
                  {
                    id: 'DECEPTIVE_TARPIT' as EmconPosture,
                    label: isFr ? 'Tarpit Déceptif TCP (Fenêtre Zéro)' : 'Deceptive TCP Tarpit (Window-Zero)',
                    desc: isFr
                      ? 'Ralentit les scanners adverses (8 Kbit/s, WIN=0) pour épuiser leurs threads.'
                      : 'Stalls hostile scanners (8 Kbit/s, TCP WIN=0) to exhaust adversary thread pools.',
                  },
                  {
                    id: 'ACTIVE_REJECT' as EmconPosture,
                    label: isFr ? 'Rejet Actif Standard (TCP RST)' : 'Standard Active Reject (TCP RST)',
                    desc: isFr
                      ? 'Coupe immédiatement les sessions avec réinitialisation explicite.'
                      : 'Terminates sessions immediately with explicit TCP reset.',
                  },
                ]
              ).map((mode) => {
                const active = emconPosture === mode.id;
                return (
                  <button
                    key={mode.id}
                    type="button"
                    data-testid={`emcon-posture-${mode.id.toLowerCase()}`}
                    aria-pressed={active}
                    onClick={() => {
                      setEmconPosture(mode.id);
                      appendMissionEvent(
                        isFr
                          ? `Posture EMCON basculée : ${mode.id}`
                          : `Switched EMCON perimeter posture to ${mode.id}`,
                        mode.id === 'ACTIVE_REJECT' ? 'rose' : 'emerald'
                      );
                    }}
                    className={`text-left px-2.5 py-2 rounded-lg border transition-colors cursor-pointer ${
                      active
                        ? 'bg-emerald-950/60 border-emerald-600/80 text-emerald-100'
                        : 'bg-slate-950/80 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span>{mode.label}</span>
                      {active && (
                        <span className="text-[10px] text-emerald-400">
                          {isFr ? 'ACTIF' : 'ACTIVE'}
                        </span>
                      )}
                    </div>
                    <p className="font-sans text-[11px] text-slate-400 mt-0.5 leading-snug">
                      {mode.desc}
                    </p>
                  </button>
                );
              })}
            </div>

            {/* Live Enforced Ruleset Snippet */}
            <div className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[10px] font-mono text-slate-400">
                <span className="inline-flex items-center gap-1 text-cyan-300">
                  <Terminal className="w-3 h-3" />
                  {firewallEngine === 'openbsd_pf'
                    ? '/etc/pf.conf · blackops'
                    : firewallEngine === 'freebsd_ipfw'
                      ? '/etc/ipfw.rules · table(66)'
                      : 'nftables.conf · blackops'}
                </span>
                <button
                  type="button"
                  onClick={handleCopyRule}
                  className="inline-flex items-center gap-1 text-slate-300 hover:text-emerald-300 cursor-pointer"
                >
                  {copiedRule ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      <span>{isFr ? 'Copié' : 'Copied'}</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>{isFr ? 'Copier' : 'Copy'}</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="text-[10px] font-mono text-emerald-300/95 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                {generatedFirewallRule}
              </pre>
            </div>
          </div>

          {/* Out-of-Band Air-Gapped WORM Forensic PCAP Vault */}
          <div className="pt-2.5 border-t border-slate-800/90 flex items-center justify-between gap-2 font-mono text-[11px]">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-slate-200 font-semibold">
                <Lock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="truncate">
                  {isFr ? 'Coffre PCAP WORM (SPAN Passif)' : 'WORM PCAP Vault (Passive SPAN)'}
                </span>
              </div>
              <div className="text-[10px] text-slate-400 truncate mt-0.5 tabular-nums">
                SHA-256: {custodyHash.slice(0, 16)}…
              </div>
            </div>
            <button
              type="button"
              aria-pressed={passiveSpanVaultArmed}
              onClick={() => setPassiveSpanVaultArmed((prev) => !prev)}
              className={`px-2.5 py-1 rounded-md border text-[10px] font-bold shrink-0 transition-colors cursor-pointer ${
                passiveSpanVaultArmed
                  ? 'bg-cyan-950/70 border-cyan-600/80 text-cyan-200'
                  : 'bg-slate-950 border-slate-700 text-slate-400'
              }`}
            >
              {passiveSpanVaultArmed
                ? isFr
                  ? 'CAPTURE WORM ON'
                  : 'WORM TAP ARMED'
                : isFr
                  ? 'EN VEILLE'
                  : 'STANDBY'}
            </button>
          </div>
        </div>

        {/* Column 2: MITRE Engage Cyber Deception & Canary Decoys (5 cols) */}
        <div className="xl:col-span-5 bg-slate-900/75 border border-slate-800 rounded-xl p-3.5 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-amber-300">
              <Zap className="w-3.5 h-3.5" />
              <span>
                {isFr
                  ? 'Matrice Déception MITRE Engage & Leurres Canaris'
                  : 'MITRE Engage Cyber Deception & Canary Decoys'}
              </span>
            </div>
            <span className="font-mono text-[10px] text-slate-400 tabular-nums">
              {armedDecoysCount}/{decoys.length} {isFr ? 'armés' : 'armed'} · {totalTripwireHits}{' '}
              {isFr ? 'déclenchements' : 'tripwire hits'}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 flex-1">
            {decoys.map((decoy) => (
              <div
                key={decoy.id}
                className={`rounded-lg p-2.5 border flex flex-col justify-between gap-2 transition-colors ${
                  decoy.armed
                    ? 'bg-slate-950/90 border-amber-800/60'
                    : 'bg-slate-950/50 border-slate-800 opacity-75'
                }`}
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-1.5 font-mono text-[10px]">
                    <span className="font-bold text-amber-300">{decoy.codeName}</span>
                    <button
                      type="button"
                      onClick={() => handleToggleDecoyArm(decoy.id)}
                      className={`px-1.5 py-0.5 rounded border text-[9px] font-bold cursor-pointer ${
                        decoy.armed
                          ? 'bg-emerald-950/80 border-emerald-700 text-emerald-300'
                          : 'bg-slate-900 border-slate-700 text-slate-400'
                      }`}
                    >
                      {decoy.armed ? (isFr ? 'ARMÉ' : 'ARMED') : isFr ? 'VEILLE' : 'STANDBY'}
                    </button>
                  </div>
                  <div className="text-xs font-semibold text-slate-100 leading-snug">
                    {isFr ? decoy.frName : decoy.enName}
                  </div>
                  <div className="font-mono text-[10px] text-cyan-300/90 truncate" title={decoy.endpoint}>
                    {decoy.endpoint}
                  </div>
                  <div className="font-mono text-[10px] text-slate-400 truncate">
                    {decoy.engageId}
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between gap-2 font-mono text-[10px]">
                  <span className="text-slate-400 tabular-nums">
                    {isFr ? 'Impacts' : 'Hits'}:{' '}
                    <strong className="text-rose-300">{decoy.tripwireHits}</strong>
                  </span>
                  <button
                    type="button"
                    data-testid={`trigger-decoy-${decoy.id}`}
                    onClick={() => handleSimulateTripwire(decoy)}
                    className="px-2 py-1 rounded bg-rose-950/80 hover:bg-rose-900/80 border border-rose-700/80 text-rose-200 font-semibold transition-colors cursor-pointer"
                  >
                    {decoy.armed
                      ? isFr
                        ? 'Simuler Piège'
                        : 'Simulate Tripwire'
                      : isFr
                        ? 'Armer & Simuler'
                        : 'Arm & Simulate'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Column 3: Covert Shadow-Sinkhole Queue (3 cols) */}
        <div className="xl:col-span-3 bg-slate-900/75 border border-slate-800 rounded-xl p-3.5 flex flex-col justify-between gap-3">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-rose-300">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{isFr ? 'File Shadow-Sinkhole' : 'Shadow-Sinkhole Queue'}</span>
              </div>
              <span className="font-mono text-[11px] font-bold text-rose-200 tabular-nums">
                {sinkholedIocs.length}
              </span>
            </div>

            <p className="text-[11px] text-slate-400 leading-snug">
              {isFr
                ? 'Détourne silencieusement les IOC Critiques/Élevés vers 198.18.0.66 sans alerter l’opérateur C2.'
                : 'Silently diverts Critical/High IOCs to 198.18.0.66 without alerting the adversary C2 operator.'}
            </p>

            <button
              type="button"
              data-testid="blackops-batch-sinkhole-btn"
              disabled={filteredCriticalHighCandidates.length === 0}
              onClick={() => onBatchSinkholeCriticalHigh(filteredCriticalHighCandidates)}
              className={`w-full px-2.5 py-2 rounded-lg font-mono text-[11px] font-semibold border transition-colors ${
                filteredCriticalHighCandidates.length > 0
                  ? 'bg-rose-950/80 hover:bg-rose-900/80 border-rose-700 text-rose-100 cursor-pointer'
                  : 'bg-slate-950 border-slate-800 text-slate-500 cursor-not-allowed'
              }`}
            >
              {isFr
                ? `Sinkhole Critiques/Élevés filtrés (${filteredCriticalHighCandidates.length})`
                : `Sinkhole Filtered Critical/High (${filteredCriticalHighCandidates.length})`}
            </button>

            <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
              {sinkholedIocs.length === 0 ? (
                <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 font-mono text-[11px] text-slate-500 text-center">
                  {isFr
                    ? 'Aucun IOC en shadow-sinkhole actif.'
                    : 'No IOCs currently diverted to shadow-sinkhole.'}
                </div>
              ) : (
                sinkholedIocs.map((ioc) => (
                  <div
                    key={ioc.id}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-rose-900/60 font-mono text-[10px]"
                  >
                    <div className="min-w-0">
                      <div className="text-rose-200 font-semibold truncate">{ioc.indicatorValue}</div>
                      <div className="text-slate-400 truncate">
                        {(isFr
                          ? ioc.severity === 'critical'
                            ? 'CRITIQUE'
                            : ioc.severity === 'high'
                              ? 'ÉLEVÉ'
                              : 'MOYEN'
                          : ioc.severity.toUpperCase())}{' '}
                        · {ioc.threatActor}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onToggleShadowSinkhole(ioc)}
                      title={isFr ? 'Retirer du sinkhole' : 'Release from sinkhole'}
                      className="p-1 rounded text-slate-400 hover:text-rose-300 hover:bg-slate-900 shrink-0 cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {sinkholedIocs.length > 0 && (
            <button
              type="button"
              onClick={onClearAllSinkholes}
              className="w-full px-2 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 font-mono text-[10px] text-slate-300 hover:text-slate-100 transition-colors cursor-pointer"
            >
              {isFr ? 'Purger la file Sinkhole' : 'Clear Sinkhole Queue'}
            </button>
          )}
        </div>
      </div>

      {/* Immutable Black Ops Custody & Mission Activity Timeline */}
      <div className="pt-3 border-t border-slate-800/90 space-y-2">
        <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
          <span className="text-slate-300 font-semibold">
            {isFr ? 'Journal Scellé des Opérations Black Ops (SHA-256)' : 'Sealed Black Ops Operations Ledger (SHA-256)'}
          </span>
          <span className="text-slate-500 tabular-nums">
            ROOT: {custodyHash.slice(0, 16)}
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2 font-mono text-[10.5px]">
          {missionEvents.slice(0, 3).map((ev) => (
            <div
              key={ev.id}
              className="px-2.5 py-2 rounded-lg bg-slate-900/70 border border-slate-800 flex items-start justify-between gap-2"
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-1.5 text-slate-400 tabular-nums">
                  <span
                    className={
                      ev.tone === 'rose'
                        ? 'text-rose-400 font-bold'
                        : ev.tone === 'amber'
                          ? 'text-amber-400 font-bold'
                          : ev.tone === 'cyan'
                            ? 'text-cyan-400 font-bold'
                            : 'text-emerald-400 font-bold'
                    }
                  >
                    {ev.utc}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="text-slate-500">{ev.digest}</span>
                </div>
                <div className="text-slate-200 leading-snug">{ev.action}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
};
