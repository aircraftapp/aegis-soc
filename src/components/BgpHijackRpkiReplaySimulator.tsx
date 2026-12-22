import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Play,
  Pause,
  RotateCcw,
  Copy,
  Check,
  Download,
  Terminal,
  Network,
  AlertTriangle,
  CheckCircle2,
  FastForward,
} from 'lucide-react';

interface HijackScenario {
  id: string;
  title: string;
  attackType: 'SUBPREFIX_HIJACK' | 'FORGED_ORIGIN' | 'MOAS_COLLISION' | 'VALLEY_FREE_LEAK';
  legitimateAsn: string;
  legitimateOrg: string;
  legitimatePrefix: string;
  roaMaxLength: number;
  rogueAsn: string;
  rogueOrg: string;
  rogueCountry: string;
  roguePrefix: string;
  forgedAsPath: string;
  rpkiState: 'INVALID_ASN' | 'INVALID_LENGTH' | 'NOT_FOUND (ASPA_INVALID)';
  impactSummary: string;
  trafficDivertedPctNoRov: number;
  mitigationSummary: string;
}

const HIJACK_SCENARIOS: HijackScenario[] = [
  {
    id: 'SCEN-SUBPREFIX',
    title: 'Sub-Prefix /24 Origin Hijack (Invalid RPKI ROA)',
    attackType: 'SUBPREFIX_HIJACK',
    legitimateAsn: 'AS64512',
    legitimateOrg: 'AegisCore Sovereign Core EU',
    legitimatePrefix: '198.51.100.0/22',
    roaMaxLength: 22,
    rogueAsn: 'AS49505',
    rogueOrg: 'Selectel / Bulletproof Transit',
    rogueCountry: 'RU',
    roguePrefix: '198.51.100.0/24',
    forgedAsPath: '1299 3356 49505',
    rpkiState: 'INVALID_LENGTH',
    impactSummary: 'More-specific /24 beats /22 in global RIB via Longest Prefix Match, siphoning SWIFT/SEPA edge telemetry.',
    trafficDivertedPctNoRov: 84,
    mitigationSummary: 'OpenBGPd / FRRouting RPKI ROV drops /24 immediately (exceeds ROA maxLength /22 & origin ASN mismatch).',
  },
  {
    id: 'SCEN-FORGED-ORIGIN',
    title: 'Type-1 Forged Origin AS-PATH Spoof',
    attackType: 'FORGED_ORIGIN',
    legitimateAsn: 'AS64512',
    legitimateOrg: 'AegisCore Sovereign Core EU',
    legitimatePrefix: '203.0.113.0/24',
    roaMaxLength: 24,
    rogueAsn: 'AS139057',
    rogueOrg: 'Rogue Transit Relay',
    rogueCountry: 'VN',
    roguePrefix: '203.0.113.0/24',
    forgedAsPath: '3257 139057 64512',
    rpkiState: 'NOT_FOUND (ASPA_INVALID)',
    impactSummary: 'Attacker appends legitimate AS64512 at tail of AS-PATH to evade naive ROA origin check; caught by ASPA + strict peer AS-SET.',
    trafficDivertedPctNoRov: 61,
    mitigationSummary: 'OpenBGPd ASPA verification (`aspa-set`) + IRR/prefix-set peer filter rejects unauthorized upstream provider AS139057.',
  },
  {
    id: 'SCEN-MOAS',
    title: 'Exact-Prefix MOAS (Multiple Origin AS) Hijack',
    attackType: 'MOAS_COLLISION',
    legitimateAsn: 'AS64512',
    legitimateOrg: 'AegisCore Sovereign Core EU',
    legitimatePrefix: '192.0.2.0/24',
    roaMaxLength: 24,
    rogueAsn: 'AS200019',
    rogueOrg: 'Hostile Hosting Autonomous Sys',
    rogueCountry: 'MD',
    roguePrefix: '192.0.2.0/24',
    forgedAsPath: '174 200019',
    rpkiState: 'INVALID_ASN',
    impactSummary: 'Unauthorized origin AS200019 advertises identical /24 prefix to Cogent/DE-CIX peers, blackholing regional ingress.',
    trafficDivertedPctNoRov: 52,
    mitigationSummary: 'RPKI RTR cache marks announcement INVALID_ASN; border routers drop announcement before Adj-RIB-In acceptance.',
  },
  {
    id: 'SCEN-LEAK',
    title: 'Valley-Free BGP Route Leak via Peer IXP',
    attackType: 'VALLEY_FREE_LEAK',
    legitimateAsn: 'AS64512',
    legitimateOrg: 'AegisCore Sovereign Core EU',
    legitimatePrefix: '198.18.40.0/23',
    roaMaxLength: 23,
    rogueAsn: 'AS44477',
    rogueOrg: 'Misconfigured Regional Transit',
    rogueCountry: 'BG',
    roguePrefix: '198.18.40.0/23',
    forgedAsPath: '3356 44477 1299 64512',
    rpkiState: 'NOT_FOUND (ASPA_INVALID)',
    impactSummary: 'Customer re-advertises Tier-1 transit routes across IXP peering fabric, causing asymmetric inspection and latency spikes.',
    trafficDivertedPctNoRov: 47,
    mitigationSummary: 'RFC 9234 BGP Roles (`Only-To-Customer` OTC attribute) + OpenBGPd `role peer` + max-prefix limit stops leak at ingress.',
  },
];

const TIMELINE_STEPS = [
  { tick: 0, label: 'T+0s · Baseline', desc: 'Legitimate RPKI-valid route active across DE-CIX, France-IX, and OpenBGPd/FRR edge.' },
  { tick: 1, label: 'T+4s · Rogue UPDATE', desc: 'Attacker AS injects rogue BGP UPDATE into regional transit peer.' },
  { tick: 2, label: 'T+9s · IXP Propagation', desc: 'Malicious route propagates toward Tier-1 backbones & European IXPs.' },
  { tick: 3, label: 'T+14s · Border Validation', desc: 'AegisCore OpenBGPd / FRR evaluates RPKI ROA + ASPA + RFC 9234 OTC rules.' },
  { tick: 4, label: 'T+18s · Final State', desc: 'Steady-state forwarding posture reached (Mitigated if ROV ON, Hijacked if ROV OFF).' },
];

export const BgpHijackRpkiReplaySimulator: React.FC = () => {
  const [scenarioId, setScenarioId] = useState<string>(HIJACK_SCENARIOS[0].id);
  const [rovEnabled, setRovEnabled] = useState<boolean>(true);
  const [stepIdx, setStepIdx] = useState<number>(4);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [configTarget, setConfigTarget] = useState<'openbgpd' | 'frr' | 'roa_json'>('openbgpd');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const scenario = useMemo(
    () => HIJACK_SCENARIOS.find((s) => s.id === scenarioId) ?? HIJACK_SCENARIOS[0],
    [scenarioId]
  );

  useEffect(() => {
    if (!isPlaying) return;
    const timer = window.setInterval(() => {
      setStepIdx((prev) => {
        if (prev >= TIMELINE_STEPS.length - 1) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 1150);
    return () => window.clearInterval(timer);
  }, [isPlaying]);

  const handleLaunchReplay = () => {
    setStepIdx(0);
    setIsPlaying(true);
  };

  const openBgpdConfig = useMemo(() => {
    return `# Auto-generated OpenBGPd 7.6+ RPKI ROA & ASPA Mitigation (${scenario.id})
# Scenario: ${scenario.title}
AS ${scenario.legitimateAsn.replace('AS', '')}
router-id 198.51.100.1
fib-update yes

# 1. Live RPKI-to-Router (RTR) Validator Session (rpki-client / StayRTR)
rtr 127.0.0.1 {
    port 3323
    descr "AegisCore Sovereign rpki-client Cache"
}

# 2. Static Emergency ROA Override & ASPA Provider Guard
roa-set {
    ${scenario.legitimatePrefix} maxlen ${scenario.roaMaxLength} source-as ${scenario.legitimateAsn.replace('AS', '')}
}

aspa-set {
    customer-as ${scenario.legitimateAsn.replace('AS', '')} provider-as { 1299 3356 }
}

# 3. Block Rogue ASN & Enforce Strict RPKI Origin Validation (OVS) + RFC 9234 OTC
deny quick from any AS ${scenario.rogueAsn.replace('AS', '')}
deny quick from any ovs invalid
deny quick from any avs invalid
match from any ovs valid set localpref 150

# 4. Protect Legitimate Sovereign Prefix from More-Specific Hijack
deny quick from ebgp prefix ${scenario.roguePrefix} source-as != ${scenario.legitimateAsn.replace('AS', '')}
allow from ebgp prefix ${scenario.legitimatePrefix} ovs valid max-prefix 250000 restart 15`;
  }, [scenario]);

  const frrConfig = useMemo(() => {
    return `! Auto-generated FRRouting (FRR 10.x) RPKI ROV & Prefix Mitigation (${scenario.id})
! Scenario: ${scenario.title}
rpki
 rpki polling_period 300
 rpki cache 127.0.0.1 3323 preference 1
exit
!
ip prefix-list PROTECT-SOVEREIGN seq 10 permit ${scenario.legitimatePrefix}
ip prefix-list DROP-ROGUE-HIJACK seq 10 permit ${scenario.roguePrefix}
bgp as-path access-list BLOCK-ROGUE-AS deny _${scenario.rogueAsn.replace('AS', '')}_
bgp as-path access-list BLOCK-ROGUE-AS permit .*
!
route-map AEGIS-RPKI-IN deny 10
 match rpki invalid
!
route-map AEGIS-RPKI-IN deny 15
 match ip address prefix-list DROP-ROGUE-HIJACK
 match as-path BLOCK-ROGUE-AS
!
route-map AEGIS-RPKI-IN permit 20
 match rpki valid
 set local-preference 150
!
route-map AEGIS-RPKI-IN permit 30
 match rpki notfound
 set local-preference 100
!
router bgp ${scenario.legitimateAsn.replace('AS', '')}
 bgp router-id 198.51.100.1
 bgp log-neighbor-changes
 neighbor 192.0.2.254 remote-as 1299
 neighbor 192.0.2.254 role customer
 address-family ipv4 unicast
  neighbor 192.0.2.254 route-map AEGIS-RPKI-IN in
  neighbor 192.0.2.254 maximum-prefix 250000 80
 exit-address-family
exit`;
  }, [scenario]);

  const roaJsonConfig = useMemo(() => {
    return JSON.stringify(
      {
        schema: 'aegiscore.rpki_roa_mitigation.v1',
        scenarioId: scenario.id,
        generatedAtUtc: new Date().toISOString(),
        roas: [
          {
            prefix: scenario.legitimatePrefix,
            maxLength: scenario.roaMaxLength,
            asn: scenario.legitimateAsn,
            ta: 'RIPE NCC Sovereign RPKI',
          },
        ],
        blockedAnnouncement: {
          rogueAsn: scenario.rogueAsn,
          roguePrefix: scenario.roguePrefix,
          forgedAsPath: scenario.forgedAsPath,
          rpkiValidationResult: scenario.rpkiState,
          action: 'REJECT_ADJ_RIB_IN',
        },
      },
      null,
      2
    );
  }, [scenario]);

  const activeConfigText =
    configTarget === 'openbgpd' ? openBgpdConfig : configTarget === 'frr' ? frrConfig : roaJsonConfig;

  const handleCopy = () => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(activeConfigText);
    }
    setCopiedId(configTarget);
    window.setTimeout(() => setCopiedId(null), 1600);
  };

  const handleDownloadConfig = () => {
    const ext = configTarget === 'openbgpd' ? 'bgpd.conf' : configTarget === 'frr' ? 'frr.conf' : 'roa-mitigation.json';
    const blob = new Blob([activeConfigText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-${scenario.id.toLowerCase()}-${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const hijackActive = stepIdx >= 1;
  const ixpReached = stepIdx >= 2;
  const borderEvaluated = stepIdx >= 3;
  const isMitigated = borderEvaluated && rovEnabled;
  const isCompromised = borderEvaluated && !rovEnabled;

  return (
    <div
      data-testid="bgp-hijack-rpki-replay-simulator"
      className="bg-slate-950/90 border border-cyan-500/30 rounded-xl overflow-hidden shadow-xl shadow-cyan-950/20"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-gradient-to-r from-slate-950 via-rose-950/25 to-cyan-950/30 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold uppercase tracking-wide text-slate-100">
              Interactive BGP Hijack &amp; RPKI ROA Replay Simulator
            </h3>
            <span
              className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded border ${
                rovEnabled
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  : 'bg-rose-500/15 text-rose-300 border-rose-500/40'
              }`}
            >
              {rovEnabled ? 'RPKI ROV + ASPA ENFORCED' : 'UNPROTECTED (ROV OFF)'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Replay rogue BGP prefix announcements across European IXPs and auto-generate production OpenBGPd &amp; FRRouting RPKI mitigation configs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setRovEnabled((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold border transition-colors cursor-pointer inline-flex items-center gap-1.5 ${
              rovEnabled
                ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/50 hover:bg-emerald-500/30'
                : 'bg-rose-500/20 text-rose-200 border-rose-500/50 hover:bg-rose-500/30'
            }`}
          >
            {rovEnabled ? <ShieldCheck className="w-3.5 h-3.5" /> : <ShieldAlert className="w-3.5 h-3.5" />}
            <span>RPKI ROV: {rovEnabled ? 'ON' : 'OFF'}</span>
          </button>

          <button
            type="button"
            data-testid="launch-bgp-hijack-replay-btn"
            onClick={isPlaying ? () => setIsPlaying(false) : handleLaunchReplay}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isPlaying ? 'Pause Replay' : 'Replay Hijack'}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsPlaying(false);
              setStepIdx((prev) => (prev + 1) % TIMELINE_STEPS.length);
            }}
            className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-mono inline-flex items-center gap-1 cursor-pointer"
            title="Advance single propagation tick"
          >
            <FastForward className="w-3.5 h-3.5 text-cyan-400" />
            <span>Step</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsPlaying(false);
              setStepIdx(0);
            }}
            className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 text-xs font-mono inline-flex items-center gap-1 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Scenario Selector Strip */}
      <div className="px-5 py-3 bg-slate-900/70 border-b border-slate-800 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2">
        {HIJACK_SCENARIOS.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => {
              setScenarioId(s.id);
              setStepIdx(4);
              setIsPlaying(false);
            }}
            className={`text-left p-2.5 rounded-lg border transition-all cursor-pointer ${
              s.id === scenarioId
                ? 'bg-cyan-950/40 border-cyan-400/70 text-slate-100'
                : 'bg-slate-950/70 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
            }`}
          >
            <div className="text-[11px] font-bold truncate">{s.title}</div>
            <div className="text-[10px] font-mono text-rose-300 mt-0.5">
              {s.rogueAsn} ({s.rogueCountry}) → {s.roguePrefix}
            </div>
          </button>
        ))}
      </div>

      {/* Animated Visual AS-Path Propagation Map (SVG) */}
      <div className="p-5 border-b border-slate-800 bg-slate-950 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="text-cyan-300 font-bold">
            VISUAL AS-PATH PROPAGATION TOPOLOGY · {TIMELINE_STEPS[stepIdx].label}
          </span>
          <span className="text-slate-400">{TIMELINE_STEPS[stepIdx].desc}</span>
        </div>

        <div className="overflow-x-auto bg-slate-900/50 border border-slate-800 rounded-xl p-3">
          <svg
            viewBox="0 0 960 285"
            className="w-full min-w-[740px] h-[250px]"
            role="img"
            aria-label="Interactive BGP Hijack AS-Path Propagation and RPKI Deflection Graph"
          >
            {/* Background Tactical Grid */}
            <defs>
              <pattern id="bgpGrid" width="32" height="32" patternUnits="userSpaceOnUse">
                <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#1e293b" strokeWidth="0.6" />
              </pattern>
            </defs>
            <rect width="960" height="285" fill="url(#bgpGrid)" rx="8" />

            {/* Legitimate Path: Origin AS -> Tier-1 -> IXP -> Protected OpenBGPd/FRR */}
            <path
              d="M 185 72 L 380 72 L 580 120 L 760 76"
              fill="none"
              stroke="#10b981"
              strokeWidth="2.5"
              strokeOpacity="0.85"
            />
            <path
              d="M 580 120 L 760 206"
              fill="none"
              stroke="#10b981"
              strokeWidth="2.5"
              strokeOpacity="0.85"
            />

            {/* Malicious Propagation Path */}
            <path
              d="M 185 212 L 380 212"
              fill="none"
              stroke={hijackActive ? '#f43f5e' : '#334155'}
              strokeWidth={hijackActive ? 3.5 : 1.5}
              strokeDasharray={hijackActive ? '8 4' : '4 4'}
            />
            <path
              d="M 380 212 L 580 120"
              fill="none"
              stroke={ixpReached ? '#f43f5e' : '#334155'}
              strokeWidth={ixpReached ? 3.5 : 1.5}
              strokeDasharray={ixpReached ? '8 4' : '4 4'}
            />
            {/* Propagation into OpenBGPd & FRRouting Edge */}
            <path
              d="M 580 120 L 760 76"
              fill="none"
              stroke={
                isCompromised ? '#f43f5e' : isMitigated ? '#22d3ee' : ixpReached ? '#f59e0b' : 'transparent'
              }
              strokeWidth={borderEvaluated ? 3.5 : 2}
              strokeDasharray={isMitigated ? '4 6' : '8 4'}
            />
            <path
              d="M 580 120 L 760 206"
              fill="none"
              stroke={
                isCompromised ? '#f43f5e' : isMitigated ? '#22d3ee' : ixpReached ? '#f59e0b' : 'transparent'
              }
              strokeWidth={borderEvaluated ? 3.5 : 2}
              strokeDasharray={isMitigated ? '4 6' : '8 4'}
            />

            {/* RPKI Shield Barrier when ROV ON and border evaluated */}
            {rovEnabled && borderEvaluated && (
              <g>
                <line x1="726" y1="28" x2="726" y2="256" stroke="#10b981" strokeWidth="3" strokeDasharray="6 4" />
                <rect x="676" y="128" width="100" height="24" rx="6" fill="#064e3b" stroke="#34d399" strokeWidth="1.5" />
                <text x="726" y="144" textAnchor="middle" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                  RPKI DROP WALL
                </text>
              </g>
            )}

            {/* Node 1: Legitimate Origin AS */}
            <rect x="20" y="34" width="165" height="76" rx="10" fill="#0f172a" stroke="#10b981" strokeWidth="2" />
            <text x="32" y="54" fill="#34d399" fontSize="10" fontFamily="monospace" fontWeight="bold">
              LEGITIMATE ORIGIN
            </text>
            <text x="32" y="72" fill="#f8fafc" fontSize="13" fontFamily="monospace" fontWeight="bold">
              {scenario.legitimateAsn}
            </text>
            <text x="32" y="90" fill="#94a3b8" fontSize="10" fontFamily="monospace">
              {scenario.legitimatePrefix} (ROA)
            </text>

            {/* Node 2: Rogue Attacker AS */}
            <rect
              x="20"
              y="174"
              width="165"
              height="76"
              rx="10"
              fill={hijackActive ? '#4c0519' : '#0f172a'}
              stroke={hijackActive ? '#f43f5e' : '#475569'}
              strokeWidth={hijackActive ? 2.5 : 1.5}
            />
            <text x="32" y="194" fill="#fda4af" fontSize="10" fontFamily="monospace" fontWeight="bold">
              ROGUE ATTACKER ({scenario.rogueCountry})
            </text>
            <text x="32" y="212" fill="#f8fafc" fontSize="13" fontFamily="monospace" fontWeight="bold">
              {scenario.rogueAsn}
            </text>
            <text x="32" y="230" fill="#fecdd3" fontSize="10" fontFamily="monospace">
              Injects {scenario.roguePrefix}
            </text>

            {/* Node 3: Tier-1 Clean Transit */}
            <rect x="315" y="42" width="135" height="60" rx="9" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
            <text x="327" y="64" fill="#7dd3fc" fontSize="10" fontFamily="monospace" fontWeight="bold">
              TIER-1 TRANSIT
            </text>
            <text x="327" y="82" fill="#e2e8f0" fontSize="10.5" fontFamily="monospace">
              AS1299 Arelion
            </text>

            {/* Node 4: Compromised/Leaking Transit */}
            <rect
              x="315"
              y="182"
              width="135"
              height="60"
              rx="9"
              fill={hijackActive ? '#3b0712' : '#0f172a'}
              stroke={hijackActive ? '#fb7185' : '#475569'}
              strokeWidth="1.8"
            />
            <text x="327" y="204" fill="#fda4af" fontSize="10" fontFamily="monospace" fontWeight="bold">
              LEAKING TRANSIT
            </text>
            <text x="327" y="222" fill="#f8fafc" fontSize="10" fontFamily="monospace">
              AS-PATH Propagator
            </text>

            {/* Node 5: European IXP Hub */}
            <circle
              cx="580"
              cy="120"
              r="46"
              fill={ixpReached ? '#451a03' : '#0f172a'}
              stroke={ixpReached ? '#f59e0b' : '#22d3ee'}
              strokeWidth="2.5"
            />
            <text x="580" y="114" textAnchor="middle" fill="#fde68a" fontSize="10" fontFamily="monospace" fontWeight="bold">
              DE-CIX / FR-IX
            </text>
            <text x="580" y="130" textAnchor="middle" fill="#e2e8f0" fontSize="9.5" fontFamily="monospace">
              Route Server
            </text>
            <text x="580" y="144" textAnchor="middle" fill={ixpReached ? '#fb7185' : '#34d399'} fontSize="8.5" fontFamily="monospace">
              {ixpReached ? 'ROGUE SEEN' : 'CLEAN RIB'}
            </text>

            {/* Node 6: OpenBGPd Border Router */}
            <rect
              x="760"
              y="34"
              width="180"
              height="82"
              rx="10"
              fill={isCompromised ? '#4c0519' : isMitigated ? '#052e16' : '#0f172a'}
              stroke={isCompromised ? '#f43f5e' : isMitigated ? '#10b981' : '#38bdf8'}
              strokeWidth="2.2"
            />
            <text x="774" y="56" fill="#7dd3fc" fontSize="10" fontFamily="monospace" fontWeight="bold">
              OPENBGPD 7.6 EDGE
            </text>
            <text x="774" y="75" fill="#f8fafc" fontSize="11" fontFamily="monospace" fontWeight="bold">
              {isMitigated ? 'HIJACK DROPPED (OVS)' : isCompromised ? 'RIB POISONED!' : 'MONITORING RTR'}
            </text>
            <text x="774" y="96" fill={isMitigated ? '#6ee7b7' : isCompromised ? '#fda4af' : '#94a3b8'} fontSize="9.5" fontFamily="monospace">
              {isMitigated ? '0% Traffic Diverted' : isCompromised ? `${scenario.trafficDivertedPctNoRov}% Traffic Siphoned` : 'rpki-client Synced'}
            </text>

            {/* Node 7: FRRouting Border Router */}
            <rect
              x="760"
              y="166"
              width="180"
              height="82"
              rx="10"
              fill={isCompromised ? '#4c0519' : isMitigated ? '#052e16' : '#0f172a'}
              stroke={isCompromised ? '#f43f5e' : isMitigated ? '#10b981' : '#38bdf8'}
              strokeWidth="2.2"
            />
            <text x="774" y="188" fill="#67e8f9" fontSize="10" fontFamily="monospace" fontWeight="bold">
              FRROUTING 10.x CORE
            </text>
            <text x="774" y="207" fill="#f8fafc" fontSize="11" fontFamily="monospace" fontWeight="bold">
              {isMitigated ? 'ROUTE-MAP DENIED' : isCompromised ? 'TRAFFIC DIVERTED!' : 'RPKI CACHE READY'}
            </text>
            <text x="774" y="228" fill={isMitigated ? '#6ee7b7' : isCompromised ? '#fda4af' : '#94a3b8'} fontSize="9.5" fontFamily="monospace">
              {isMitigated ? 'StayRTR Strict Drop' : isCompromised ? 'LPM /24 Hijack Active' : 'RTR TCP/3323 Active'}
            </text>
          </svg>
        </div>

        {/* Timeline Step Progress Pills */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
          {TIMELINE_STEPS.map((t, idx) => (
            <button
              key={t.tick}
              type="button"
              onClick={() => {
                setIsPlaying(false);
                setStepIdx(idx);
              }}
              className={`px-2.5 py-1.5 rounded-lg border text-left font-mono text-[10px] transition-colors cursor-pointer ${
                idx === stepIdx
                  ? 'bg-cyan-500/20 border-cyan-400 text-cyan-200 font-bold'
                  : idx < stepIdx
                    ? 'bg-slate-900 border-slate-700 text-slate-300'
                    : 'bg-slate-950 border-slate-800 text-slate-500'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Bottom Split: Adj-RIB-In Table Diff & Auto-Generated Mitigation Configs */}
      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: RIB Validation Diff */}
        <div className="lg:col-span-5 space-y-3">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="font-bold text-slate-100">ADJ-RIB-IN ROUTE VALIDATION TABLE</span>
              <span className="text-[10px] text-slate-400">RFC 6811 / RFC 9234</span>
            </div>

            <div className="space-y-2 text-xs font-mono">
              <div className="p-2.5 rounded-lg bg-emerald-950/30 border border-emerald-500/30 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-emerald-300 font-bold">{scenario.legitimatePrefix}</span>
                  <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px]">RPKI VALID</span>
                </div>
                <div className="text-[11px] text-slate-300">
                  Origin: {scenario.legitimateAsn} · MaxLen: /{scenario.roaMaxLength} · LocalPref: 150
                </div>
                <div className="text-[10px] text-emerald-400 flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" /> Installed in FIB (Primary Sovereign Path)
                </div>
              </div>

              <div
                className={`p-2.5 rounded-lg border space-y-1 ${
                  isMitigated
                    ? 'bg-slate-950 border-cyan-500/40'
                    : 'bg-rose-950/35 border-rose-500/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-rose-300 font-bold">{scenario.roguePrefix}</span>
                  <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[10px]">
                    {scenario.rpkiState}
                  </span>
                </div>
                <div className="text-[11px] text-slate-300">
                  Rogue AS-PATH: <code className="text-rose-200">{scenario.forgedAsPath}</code>
                </div>
                <div
                  className={`text-[10px] flex items-center gap-1 font-semibold ${
                    isMitigated ? 'text-emerald-400' : 'text-rose-300'
                  }`}
                >
                  {isMitigated ? (
                    <>
                      <ShieldCheck className="w-3 h-3" /> REJECTED AT BORDER (OVS / ASPA DROP)
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="w-3 h-3" /> ACTIVE HIJACK — {scenario.trafficDivertedPctNoRov}% TRAFFIC DIVERTED
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300 leading-relaxed">
              <strong className="text-cyan-300">Tactical Assessment: </strong>
              {rovEnabled ? scenario.mitigationSummary : scenario.impactSummary}
            </div>
          </div>
        </div>

        {/* Right: Auto-Generated OpenBGPd / FRRouting / ROA JSON Mitigation */}
        <div className="lg:col-span-7 bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>AUTO-GENERATED RPKI ROA MITIGATION RULES</span>
            </div>

            <div className="flex items-center gap-1.5">
              <div className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[10px] font-mono">
                {(
                  [
                    { id: 'openbgpd', label: 'OpenBGPd (bgpd.conf)' },
                    { id: 'frr', label: 'FRRouting (frr.conf)' },
                    { id: 'roa_json', label: 'ROA JSON' },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setConfigTarget(t.id)}
                    className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                      configTarget === t.id
                        ? 'bg-cyan-500/20 text-cyan-300 font-bold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={handleCopy}
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-700 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedId === configTarget ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                <span>{copiedId === configTarget ? 'Copied' : 'Copy'}</span>
              </button>

              <button
                type="button"
                onClick={handleDownloadConfig}
                className="px-2.5 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-200 border border-emerald-500/40 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Download</span>
              </button>
            </div>
          </div>

          <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 text-[11px] font-mono text-cyan-200/95 overflow-x-auto max-h-64 leading-relaxed">
            {activeConfigText}
          </pre>
        </div>
      </div>
    </div>
  );
};
