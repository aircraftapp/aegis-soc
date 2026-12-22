import React, { useState, useMemo, useEffect, useRef } from 'react';
import {
  Swords,
  Shield,
  GitCompare,
  Play,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Lock,
  Terminal,
  Download,
  RefreshCw,
  Crosshair,
  Activity,
  Wrench,
  Radio,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { LegalRedPurpleBlueGovernance } from './LegalRedPurpleBlueGovernance';
import { MitreNistEbiosCoverageMatrix } from './MitreNistEbiosCoverageMatrix';
import { IamPamZeroDayTriTeamPanel } from './IamPamZeroDayTriTeamPanel';
import {
  TriTeamThreatBrief,
  useTriTeamThreatSync,
} from '../utils/triTeamThreatSync';
import { resolveFrameworkCrosswalk } from '../data/mitreNistEbiosCatalog';
import { useI18n } from '../i18n/translations';

type TeamConsoleMode = 'red' | 'purple' | 'blue';

interface ExerciseScenario {
  id: string;
  mitreId: string;
  tactic: string;
  name: string;
  targetEnclave: string;
  redCommand: string;
  expectedBlueRule: string;
  containmentAction: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  redExecuted: boolean;
  blueDetected: boolean;
  blueContained: boolean;
  purpleGapClosed: boolean;
  mttdSeconds: number | null;
  mttcSeconds: number | null;
  lastRunUtc: string | null;
  syncedBriefId?: string;
  indicatorValue?: string;
  feedSource?: string;
  asn?: string;
  countryLabel?: string;
  forensicNotes?: string;
  telemetryFingerprint?: string;
  purpleGapHypothesis?: string;
  syncedAtUtc?: string;
}

function briefToExerciseScenario(brief: TriTeamThreatBrief): ExerciseScenario {
  return {
    id: `IOC-${brief.id.slice(-8).toUpperCase()}`,
    syncedBriefId: brief.id,
    mitreId: brief.mitreId,
    tactic: brief.tactic,
    name: `[LIVE IOC] ${brief.threatActor} — ${brief.indicatorValue}`,
    targetEnclave: `${brief.targetSector} · ${brief.asn} (${brief.countryCode})`,
    redCommand: brief.redBrief.emulationCommand,
    expectedBlueRule: brief.blueBrief.detectionRule,
    containmentAction: brief.blueBrief.containmentCommand,
    severity: brief.severity,
    redExecuted: brief.redBrief.status === 'EMULATED',
    blueDetected:
      brief.blueBrief.status === 'DETECTED' || brief.blueBrief.status === 'CONTAINED',
    blueContained: brief.blueBrief.status === 'CONTAINED',
    purpleGapClosed: brief.purpleBrief.status === 'GAP_CLOSED',
    mttdSeconds: brief.blueBrief.mttdSeconds,
    mttcSeconds: brief.blueBrief.mttcSeconds,
    lastRunUtc: brief.redBrief.lastRunUtc,
    indicatorValue: brief.indicatorValue,
    feedSource: brief.feedSource,
    asn: brief.asn,
    countryLabel: `${brief.countryCode} · ${brief.country}`,
    forensicNotes: brief.forensicTelemetryNotes,
    telemetryFingerprint: brief.telemetryFingerprint,
    purpleGapHypothesis: brief.purpleBrief.gapHypothesis,
    syncedAtUtc: brief.syncedAtUtc,
  };
}

const INITIAL_SCENARIOS: ExerciseScenario[] = [
  {
    id: 'EX-01',
    mitreId: 'T1190',
    tactic: 'Initial Access',
    name: 'Edge NGFW Management Plane Auth-Bypass Probe (FortiJump / PAN-OS Pattern)',
    targetEnclave: 'DMZ Perimeter (OpenBSD PF + Commercial NGFW)',
    redCommand: 'aegis-red-sim --authorized --vector fgfm-probe --target 10.200.0.1:541 --dry-run',
    expectedBlueRule: 'Suricata SID:2049112 + OpenBSD PF <mgmt_lockdown> table',
    containmentAction: 'pfctl -t attackers -T add 198.51.100.44 && pfctl -k 198.51.100.44',
    severity: 'CRITICAL',
    redExecuted: true,
    blueDetected: true,
    blueContained: true,
    purpleGapClosed: true,
    mttdSeconds: 1.8,
    mttcSeconds: 4.1,
    lastRunUtc: '2026-11-27 10:12:04 UTC',
  },
  {
    id: 'EX-02',
    mitreId: 'T1557.002',
    tactic: 'Credential Access / Adversary-in-the-Middle',
    name: 'Transatlantic GCF/SCF ML-KEM-768 Downgrade & Harvest-Now Probe',
    targetEnclave: 'Miami NAP ↔ Guadeloupe GCF/SCF Backhaul',
    redCommand: 'aegis-red-sim --authorized --vector tls-pqc-downgrade --link GCF-EU-MIA-01',
    expectedBlueRule: 'Rosenpass Strict ML-KEM-768 Policy + Zeek JA4 Downgrade Alert',
    containmentAction: 'POST /api/pqc-gateway/rekey { tunnelIds: ["GCF-EU-MIA-01"] }',
    severity: 'CRITICAL',
    redExecuted: true,
    blueDetected: true,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: 2.4,
    mttcSeconds: null,
    lastRunUtc: '2026-11-27 10:18:30 UTC',
  },
  {
    id: 'EX-03',
    mitreId: 'T1565.002',
    tactic: 'Impact (Cyber-Physical)',
    name: 'Maritime AIS / GNSS L1 Spoofing & ECDIS Unsigned Firmware Staging',
    targetEnclave: 'Aero-Maritime Overlay (Bridge IEC 61162 / ARINC 615A)',
    redCommand: 'aegis-red-sim --authorized --vector nmea-gnss-drift --mmsi 219024811 --delta 4800m',
    expectedBlueRule: 'Aero-Maritime INS Kinematic Drift > 50m + ML-DSA-65 RoT Gate',
    containmentAction: 'Engage INS Inertial Holdover & Quarantine Unsigned Firmware Image',
    severity: 'CRITICAL',
    redExecuted: true,
    blueDetected: true,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: 3.1,
    mttcSeconds: null,
    lastRunUtc: '2026-11-27 10:25:14 UTC',
  },
  {
    id: 'EX-04',
    mitreId: 'T1059.004',
    tactic: 'Execution & Defense Evasion',
    name: 'Fileless Linux memfd_create In-Memory Payload Execution',
    targetEnclave: 'Sovereign EU Core Kubernetes / Linux eBPF Node',
    redCommand: 'aegis-red-sim --authorized --vector memfd-exec-benign --host lin-ebpf-01',
    expectedBlueRule: 'Falco eBPF LSM sys_enter_memfd_create + YARA-X Memory Scan',
    containmentAction: 'aegis-edr isolate --host lin-ebpf-01 && xdp_loader --drop-egress',
    severity: 'HIGH',
    redExecuted: false,
    blueDetected: false,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: null,
    mttcSeconds: null,
    lastRunUtc: null,
  },
  {
    id: 'EX-05',
    mitreId: 'T1078.004',
    tactic: 'Privilege Escalation',
    name: 'Unauthorized PAM Standing Privilege Escalation Attempt (Bypass Four-Eyes)',
    targetEnclave: 'IAM/PAM Vault & FIPS 140-3 HSM Quorum',
    redCommand: 'aegis-red-sim --authorized --vector pam-bypass-check --tier TIER0_FIREWALL_KERNEL',
    expectedBlueRule: 'PAM Zero-Standing Policy + OpenBao Ephemeral Cert Rejection',
    containmentAction: 'Revoke OIDC Session & Lock Principal Pending FIDO2 Re-Attestation',
    severity: 'HIGH',
    redExecuted: true,
    blueDetected: false,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: null,
    mttcSeconds: null,
    lastRunUtc: '2026-11-27 10:29:45 UTC',
  },
  {
    id: 'EX-06',
    mitreId: 'T0855',
    tactic: 'Impair Process Control (ICS/OT · TA0107)',
    name: 'Purdue L3→L2 Lateral Modbus Write Burst Across OT Air-Lock Diode',
    targetEnclave: 'OT/IT Optical Air-Lock & Siemens SCALANCE',
    redCommand: 'aegis-red-sim --authorized --matrix ics --vector modbus-fc16-burst --diode IT_TO_OT',
    expectedBlueRule: 'Hardware Optical Diode Unidirectional Block + SCALANCE DPI',
    containmentAction: 'Drop TCP/502 Session & Seal Air-Lock Quarantine Vault',
    severity: 'CRITICAL',
    redExecuted: false,
    blueDetected: false,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: null,
    mttcSeconds: null,
    lastRunUtc: null,
  },
  {
    id: 'EX-07',
    mitreId: 'T1595',
    tactic: 'Reconnaissance & Resource Development (TA0043 / TA0042)',
    name: 'External ASN Port-Sweep & Newly Registered Staging Domain Correlation',
    targetEnclave: 'WAN Edge BGP / DNS RPZ & OpenBSD PF Perimeter',
    redCommand: 'aegis-red-sim --authorized --tactic TA0043 --vector asn-port-probe --dry-run',
    expectedBlueRule: 'OpenBSD PF SYN Tarpit + MISP/OTX ASN Geofence + DNS RPZ Block',
    containmentAction: 'pfctl -t recon_scanners -T add 198.51.100.77 && rpz-sinkhole --apply',
    severity: 'HIGH',
    redExecuted: true,
    blueDetected: true,
    blueContained: true,
    purpleGapClosed: true,
    mttdSeconds: 1.4,
    mttcSeconds: 2.9,
    lastRunUtc: '2026-11-27 10:33:10 UTC',
  },
  {
    id: 'EX-08',
    mitreId: 'T1543',
    tactic: 'Persistence & Discovery (TA0003 / TA0007)',
    name: 'Unauthorized Systemd Unit Staging & Internal VXLAN/EVPN Subnet Enumeration',
    targetEnclave: 'Core Data Center Leaf/Spine Fabric (Arista / Cisco OSPF-BGP)',
    redCommand: 'aegis-red-sim --authorized --tactic TA0003 --vector systemd-unit-canary --dry-run',
    expectedBlueRule: 'eBPF Unit-File FIM + Zeek East-West Discovery Alert + NSX-T Micro-Seg',
    containmentAction: 'aegis-edr quarantine-unit && nft add element inet aegis eastwest_deny { 10.240.8.19 }',
    severity: 'HIGH',
    redExecuted: false,
    blueDetected: false,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: null,
    mttcSeconds: null,
    lastRunUtc: null,
  },
  {
    id: 'EX-09',
    mitreId: 'T1041',
    tactic: 'Collection & Exfiltration (TA0009 / TA0010)',
    name: 'Encrypted Archive Staging & Anomalous Outbound TLS Exfiltration Burst',
    targetEnclave: 'Sovereign Tier-0 Data Vault & F5/Palo Alto Egress Gateway',
    redCommand: 'aegis-red-sim --authorized --tactic TA0010 --vector egress-exfil-canary --dry-run',
    expectedBlueRule: 'F5/Palo Alto SSL Inspection + eBPF XDP Egress Rate-Limiter + DLP Alert',
    containmentAction: 'soar-killswitch --egress-cutoff --host vault-node-02',
    severity: 'CRITICAL',
    redExecuted: true,
    blueDetected: true,
    blueContained: true,
    purpleGapClosed: true,
    mttdSeconds: 2.1,
    mttcSeconds: 3.6,
    lastRunUtc: '2026-11-27 10:37:52 UTC',
  },
  {
    id: 'EX-10',
    mitreId: 'T1660',
    tactic: 'Initial Access (Mobile / MDM · TA0027)',
    name: 'Executive Mobile Smishing Redirect & Rogue MDM Profile Enrollment Probe',
    targetEnclave: 'Executive & Field Mobile Fleet (MDM + Per-App WireGuard PQC)',
    redCommand: 'aegis-red-sim --authorized --matrix mobile --tactic TA0027 --vector smishing-link-sim',
    expectedBlueRule: 'Protective DoH Resolver + Hardware Key Attestation + ZTNA Posture Gate',
    containmentAction: 'mdm-revoke --device-posture-fail && oidc-kill-session --principal exec-mob-04',
    severity: 'HIGH',
    redExecuted: false,
    blueDetected: false,
    blueContained: false,
    purpleGapClosed: false,
    mttdSeconds: null,
    mttcSeconds: null,
    lastRunUtc: null,
  },
];

interface ConsoleLogEntry {
  id: string;
  timestampUtc: string;
  team: 'RED' | 'BLUE' | 'PURPLE';
  scenarioId: string;
  message: string;
}

export const RedBluePurpleConsole: React.FC = () => {
  const { lang } = useI18n();
  const [activeTeam, setActiveTeam] = useState<TeamConsoleMode>('purple');
  const [roeAuthorized, setRoeAuthorized] = useState<boolean>(true);
  const [baseScenarios, setBaseScenarios] = useState<ExerciseScenario[]>(INITIAL_SCENARIOS);
  const [expandedScenarioId, setExpandedScenarioId] = useState<string | null>(null);
  const { briefs: syncedBriefs, updateBrief } = useTriTeamThreatSync();
  const knownSyncedIdsRef = useRef<Set<string>>(new Set(syncedBriefs.map((b) => b.id)));
  const [runningId, setRunningId] = useState<string | null>(null);
  const [logs, setLogs] = useState<ConsoleLogEntry[]>([
    {
      id: 'LOG-1',
      timestampUtc: '10:12:04 UTC',
      team: 'RED',
      scenarioId: 'EX-01',
      message: 'Executed authorized fgfm-probe emulation against DMZ perimeter.',
    },
    {
      id: 'LOG-2',
      timestampUtc: '10:12:08 UTC',
      team: 'BLUE',
      scenarioId: 'EX-01',
      message: 'Suricata SID:2049112 fired (MTTD 1.8s). OpenBSD PF table block enforced (MTTC 4.1s).',
    },
    {
      id: 'LOG-3',
      timestampUtc: '10:29:45 UTC',
      team: 'PURPLE',
      scenarioId: 'EX-05',
      message: 'Blind spot flagged on PAM bypass emulation — awaiting Sigma/OpenBao alert rule deployment.',
    },
  ]);

  const syncedScenarios = useMemo(
    () => syncedBriefs.map(briefToExerciseScenario),
    [syncedBriefs]
  );

  const scenarios = useMemo(
    () => [...syncedScenarios, ...baseScenarios],
    [syncedScenarios, baseScenarios]
  );

  const appendLog = (team: 'RED' | 'BLUE' | 'PURPLE', scenarioId: string, message: string) => {
    const ts = new Date().toISOString().slice(11, 19) + ' UTC';
    setLogs((prev) => [
      { id: `LOG-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, timestampUtc: ts, team, scenarioId, message },
      ...prev.slice(0, 29),
    ]);
  };

  useEffect(() => {
    const newlyArrived = syncedBriefs.filter((b) => !knownSyncedIdsRef.current.has(b.id));
    if (newlyArrived.length === 0) return;
    for (const brief of newlyArrived) {
      knownSyncedIdsRef.current.add(brief.id);
      appendLog(
        'PURPLE',
        `IOC-${brief.id.slice(-8).toUpperCase()}`,
        `Live Threat Intel synced (${brief.severity} · ${brief.indicatorValue} · ${brief.threatActor}) across Red, Blue & Purple queues.`
      );
    }
  }, [syncedBriefs]);

  const handleRunRedEmulation = (scenario: ExerciseScenario) => {
    if (!roeAuthorized) return;
    setRunningId(scenario.id);
    setTimeout(() => {
      const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
      const detected = scenario.id !== 'EX-05' || scenario.purpleGapClosed;
      const mttd = detected ? Number((1.4 + Math.random() * 2.1).toFixed(1)) : null;

      if (scenario.syncedBriefId) {
        updateBrief(scenario.syncedBriefId, (brief) => ({
          ...brief,
          redBrief: {
            ...brief.redBrief,
            status: 'EMULATED',
            lastRunUtc: nowUtc,
          },
          blueBrief: {
            ...brief.blueBrief,
            status:
              brief.blueBrief.status === 'CONTAINED'
                ? 'CONTAINED'
                : detected
                  ? 'DETECTED'
                  : brief.blueBrief.status,
            mttdSeconds: mttd ?? brief.blueBrief.mttdSeconds,
          },
        }));
      } else {
        setBaseScenarios((prev) =>
          prev.map((s) =>
            s.id === scenario.id
              ? {
                  ...s,
                  redExecuted: true,
                  blueDetected: detected,
                  blueContained: s.purpleGapClosed ? true : s.blueContained,
                  mttdSeconds: mttd,
                  lastRunUtc: nowUtc,
                }
              : s
          )
        );
      }
      appendLog(
        'RED',
        scenario.id,
        `Authorized adversary emulation (${scenario.mitreId}) launched on ${scenario.targetEnclave}.`
      );
      if (detected) {
        appendLog(
          'BLUE',
          scenario.id,
          `Telemetry alert triggered (${scenario.expectedBlueRule}) in ${mttd}s. Ready for containment.`
        );
      } else {
        appendLog(
          'PURPLE',
          scenario.id,
          `DETECTION GAP IDENTIFIED for ${scenario.mitreId}: Red emulation bypassed alerting. Remediate in Purple Console.`
        );
      }
      setRunningId(null);
    }, 450);
  };

  const handleBlueContain = (scenario: ExerciseScenario) => {
    const mttc = Number((2.2 + Math.random() * 3.0).toFixed(1));
    if (scenario.syncedBriefId) {
      updateBrief(scenario.syncedBriefId, (brief) => ({
        ...brief,
        blueBrief: {
          ...brief.blueBrief,
          status: 'CONTAINED',
          mttdSeconds: brief.blueBrief.mttdSeconds ?? 1.9,
          mttcSeconds: mttc,
        },
      }));
    } else {
      setBaseScenarios((prev) =>
        prev.map((s) =>
          s.id === scenario.id
            ? {
                ...s,
                blueDetected: true,
                blueContained: true,
                mttdSeconds: s.mttdSeconds ?? 1.9,
                mttcSeconds: mttc,
              }
            : s
        )
      );
    }
    appendLog(
      'BLUE',
      scenario.id,
      `Containment enforced (${scenario.containmentAction}) in ${mttc}s.`
    );
  };

  const handlePurpleCloseGap = (scenario: ExerciseScenario) => {
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    if (scenario.syncedBriefId) {
      updateBrief(scenario.syncedBriefId, (brief) => ({
        ...brief,
        redBrief: {
          ...brief.redBrief,
          status: 'EMULATED',
          lastRunUtc: brief.redBrief.lastRunUtc ?? nowUtc,
        },
        blueBrief: {
          ...brief.blueBrief,
          status: 'CONTAINED',
          mttdSeconds: brief.blueBrief.mttdSeconds ?? 1.6,
          mttcSeconds: brief.blueBrief.mttcSeconds ?? 3.4,
        },
        purpleBrief: {
          ...brief.purpleBrief,
          status: 'GAP_CLOSED',
          verifiedAtUtc: nowUtc,
        },
      }));
    } else {
      setBaseScenarios((prev) =>
        prev.map((s) =>
          s.id === scenario.id
            ? {
                ...s,
                redExecuted: true,
                blueDetected: true,
                blueContained: true,
                purpleGapClosed: true,
                mttdSeconds: s.mttdSeconds ?? 1.6,
                mttcSeconds: s.mttcSeconds ?? 3.4,
              }
            : s
        )
      );
    }
    appendLog(
      'PURPLE',
      scenario.id,
      `Detection & prevention rule hardened (${scenario.expectedBlueRule}). ATT&CK ${scenario.mitreId} gap closed & verified.`
    );
  };

  const metrics = useMemo(() => {
    const executed = scenarios.filter((s) => s.redExecuted).length;
    const detected = scenarios.filter((s) => s.blueDetected).length;
    const contained = scenarios.filter((s) => s.blueContained).length;
    const blindSpots = scenarios.filter((s) => s.redExecuted && !s.blueDetected).length;
    const coveragePct = scenarios.length > 0 ? Math.round((detected / scenarios.length) * 100) : 0;
    const preventionPct = scenarios.length > 0 ? Math.round((contained / scenarios.length) * 100) : 0;
    return { executed, detected, contained, blindSpots, coveragePct, preventionPct };
  }, [scenarios]);

  const frameworkCoverageSets = useMemo(() => {
    const covered: string[] = [];
    const validated: string[] = [];
    for (const sc of scenarios) {
      const cw = resolveFrameworkCrosswalk(`${sc.mitreId} ${sc.tactic}`, sc.targetEnclave);
      covered.push(cw.mitreTacticId);
      if (sc.purpleGapClosed || sc.blueContained) {
        validated.push(cw.mitreTacticId);
      }
    }
    return { covered, validated };
  }, [scenarios]);

  const handleExportExerciseReport = () => {
    const report = {
      exportedAtUtc: new Date().toISOString(),
      suite: 'AegisCore Tri-Team Cyber Operations (Red / Purple / Blue)',
      complianceAlignment: [
        'MITRE ATT&CK Enterprise (14 Tactics)',
        'MITRE ATT&CK ICS/OT (12 Tactics)',
        'MITRE ATT&CK Mobile (12 Tactics)',
        'NIST CSF 2.0 (GV · ID · PR · DE · RS · RC)',
        'NIST SP 800-53 Rev. 5',
        'ANSSI EBIOS Risk Manager (Workshops 1–5)',
        'DORA Art. 26 TLPT',
        'NIS2 Art. 21 Testing',
        'TIBER-EU',
      ],
      metrics,
      scenarios: scenarios.map((sc) => ({
        ...sc,
        frameworkCrosswalk: resolveFrameworkCrosswalk(
          `${sc.mitreId} ${sc.tactic}`,
          sc.targetEnclave,
          '',
          lang === 'fr' ? 'fr' : 'en'
        ),
      })),
      timelineLogs: logs,
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-red-purple-blue-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5 font-sans">
      {/* Header & Team Mode Switcher */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              <Crosshair className="w-5 h-5 text-purple-400" />
              <span>Tri-Team Cyber Operations Consoles — Red · Purple · Blue</span>
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Authorized Adversary Emulation (Red) · Collaborative Detection Engineering (Purple) · Active Defense &amp; Containment (Blue) · DORA Art. 26 TLPT / TIBER-EU Ready
            </p>
          </div>

          <button
            type="button"
            onClick={handleExportExerciseReport}
            className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors self-start lg:self-auto"
          >
            <Download className="w-4 h-4 text-cyan-400" />
            <span>Export TLPT / Purple Report</span>
          </button>
        </div>

        {/* 3 Console Selector Tabs */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
          <button
            type="button"
            onClick={() => setActiveTeam('red')}
            className={`p-3.5 rounded-xl border text-left transition-all flex items-center justify-between ${
              activeTeam === 'red'
                ? 'bg-rose-950/70 border-rose-600 text-rose-100'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center gap-2.5">
              <Swords className="w-5 h-5 text-rose-400 shrink-0" />
              <div>
                <div className="font-bold text-sm">RED TEAM CONSOLE</div>
                <div className="text-[11px] opacity-80">Adversary Emulation &amp; RoE Probes</div>
              </div>
            </div>
            <span className="tabular-nums font-bold text-rose-300">{metrics.executed}/{scenarios.length}</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTeam('purple')}
            className={`p-3.5 rounded-xl border text-left transition-all flex items-center justify-between ${
              activeTeam === 'purple'
                ? 'bg-purple-950/70 border-purple-500 text-purple-100'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center gap-2.5">
              <GitCompare className="w-5 h-5 text-purple-400 shrink-0" />
              <div>
                <div className="font-bold text-sm">PURPLE TEAM CONSOLE</div>
                <div className="text-[11px] opacity-80">ATT&amp;CK Coverage &amp; Gap Closure</div>
              </div>
            </div>
            <span className="tabular-nums font-bold text-purple-300">{metrics.coveragePct}%</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTeam('blue')}
            className={`p-3.5 rounded-xl border text-left transition-all flex items-center justify-between ${
              activeTeam === 'blue'
                ? 'bg-sky-950/70 border-sky-500 text-sky-100'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center gap-2.5">
              <Shield className="w-5 h-5 text-sky-400 shrink-0" />
              <div>
                <div className="font-bold text-sm">BLUE TEAM CONSOLE</div>
                <div className="text-[11px] opacity-80">Detection, Hunting &amp; Containment</div>
              </div>
            </div>
            <span className="tabular-nums font-bold text-sky-300">{metrics.preventionPct}%</span>
          </button>
        </div>

        {/* Metrics Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">MITRE Techniques Run</span>
            <div className="text-xl font-bold text-rose-400 mt-0.5 tabular-nums">
              {metrics.executed} / {scenarios.length}
            </div>
            <span className="text-[11px] text-slate-400">Authorized RoE Simulations</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Blue Detection Coverage</span>
            <div className="text-xl font-bold text-sky-400 mt-0.5 tabular-nums">{metrics.coveragePct}%</div>
            <span className="text-[11px] text-slate-400">{metrics.detected} Verified Alerts</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Active Containment Rate</span>
            <div className="text-xl font-bold text-emerald-400 mt-0.5 tabular-nums">{metrics.preventionPct}%</div>
            <span className="text-[11px] text-slate-400">{metrics.contained} Threats Contained</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Open Purple Blind Spots</span>
            <div className={`text-xl font-bold mt-0.5 tabular-nums ${metrics.blindSpots > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
              {metrics.blindSpots} Gaps
            </div>
            <span className="text-[11px] text-slate-400">Ready for Rule Deployment</span>
          </div>
        </div>

        {/* Live Threat Intelligence Tri-Team Sync Status Bar */}
        <div
          data-testid="tri-team-live-intel-sync-bar"
          className="p-3 rounded-lg bg-slate-950 border border-purple-900/60 flex flex-wrap items-center justify-between gap-3 text-xs font-mono"
        >
          <div className="flex items-center gap-2 text-purple-200">
            <Radio className="w-4 h-4 text-purple-400 shrink-0" />
            <span className="font-bold">LIVE THREAT INTEL SYNC:</span>
            <span className="text-slate-300 tabular-nums">
              {syncedBriefs.length} active IOC briefing{syncedBriefs.length === 1 ? '' : 's'} synchronized across Red · Blue · Purple
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] tabular-nums">
            <span className="text-rose-300">
              Red Emulated: {syncedBriefs.filter((b) => b.redBrief.status === 'EMULATED').length}/{syncedBriefs.length}
            </span>
            <span className="text-sky-300">
              Blue Contained: {syncedBriefs.filter((b) => b.blueBrief.status === 'CONTAINED').length}/{syncedBriefs.length}
            </span>
            <span className="text-emerald-300">
              Purple Verified: {syncedBriefs.filter((b) => b.purpleBrief.status === 'GAP_CLOSED').length}/{syncedBriefs.length}
            </span>
          </div>
        </div>
      </div>

      {/* RED TEAM CONSOLE */}
      {activeTeam === 'red' && (
        <div className="bg-slate-900 border border-rose-900/60 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2 text-sm font-bold text-rose-200 font-mono">
              <Swords className="w-4 h-4 text-rose-400" />
              <span>RED TEAM — AUTHORIZED ADVERSARY EMULATION CONSOLE</span>
            </div>
            <label className="flex items-center gap-2 text-xs font-mono text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={roeAuthorized}
                onChange={(e) => setRoeAuthorized(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-rose-500"
              />
              <span>Signed Rules of Engagement (RoE) &amp; Sandbox Authorization Active</span>
            </label>
          </div>

          {!roeAuthorized && (
            <div className="p-3 rounded-lg bg-amber-950/50 border border-amber-800 text-amber-200 text-xs font-mono flex items-center gap-2">
              <Lock className="w-4 h-4 text-amber-400 shrink-0" />
              <span>Red Team execution locked. Confirm signed Rules of Engagement authorization above to run breach simulations.</span>
            </div>
          )}

          <div className="space-y-3">
            {scenarios.map((sc) => (
              <div
                key={sc.id}
                className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              >
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                    <span className="font-bold text-rose-400">{sc.mitreId}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-300 font-semibold">{sc.tactic}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">{sc.targetEnclave}</span>
                  </div>
                  <div className="text-sm font-bold text-slate-100">{sc.name}</div>
                  <div className="text-[11px] font-mono text-slate-400 bg-slate-900/90 px-2.5 py-1.5 rounded border border-slate-800 flex items-center gap-2 overflow-x-auto">
                    <Terminal className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                    <code>{sc.redCommand}</code>
                  </div>
                  {sc.forensicNotes && (
                    <div>
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedScenarioId((prev) => (prev === sc.id ? null : sc.id))
                        }
                        className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {expandedScenarioId === sc.id ? (
                          <ChevronUp className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronDown className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {expandedScenarioId === sc.id
                            ? 'Hide Forensic IOC Notes'
                            : 'Expand Forensic IOC Notes'}
                        </span>
                      </button>
                      {expandedScenarioId === sc.id && (
                        <div className="mt-1.5 p-2.5 rounded-lg bg-slate-900 border border-cyan-900/50 text-[11px] space-y-1">
                          <div className="font-mono text-[10px] text-cyan-300">
                            {sc.telemetryFingerprint} · {sc.feedSource} · {sc.countryLabel}
                          </div>
                          <p className="text-slate-300 leading-relaxed">{sc.forensicNotes}</p>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  <div className="text-right text-[11px] font-mono">
                    <div className={sc.redExecuted ? 'text-rose-300 font-bold' : 'text-slate-500'}>
                      {sc.redExecuted ? 'EMULATED' : 'READY'}
                    </div>
                    <div className="text-slate-500">{sc.lastRunUtc || 'Not yet run'}</div>
                  </div>
                  <button
                    type="button"
                    disabled={!roeAuthorized || runningId === sc.id}
                    onClick={() => handleRunRedEmulation(sc)}
                    className="px-3 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white font-mono font-bold text-xs flex items-center gap-1.5 transition-colors"
                  >
                    {runningId === sc.id ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Play className="w-3.5 h-3.5" />
                    )}
                    <span>{runningId === sc.id ? 'Running...' : 'Launch Emulation'}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* BLUE TEAM CONSOLE */}
      {activeTeam === 'blue' && (
        <div className="bg-slate-900 border border-sky-900/60 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2 text-sm font-bold text-sky-200 font-mono">
              <Shield className="w-4 h-4 text-sky-400" />
              <span>BLUE TEAM — LIVE DETECTION, HUNTING &amp; CONTAINMENT CONSOLE</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              OpenBSD PF · FreeBSD IPFW · Linux eBPF/XDP · Suricata · Falco · PAM Kill Switch
            </span>
          </div>

          <div className="space-y-3">
            {scenarios.map((sc) => (
              <div
                key={sc.id}
                className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              >
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                    <span className="font-bold text-sky-400">{sc.id} ({sc.mitreId})</span>
                    <span className="text-slate-600">·</span>
                    <span className={sc.blueDetected ? 'text-emerald-400 font-bold' : sc.redExecuted ? 'text-rose-400 font-bold' : 'text-slate-500'}>
                      {sc.blueDetected ? 'ALERT DETECTED' : sc.redExecuted ? 'MISSED (BLIND SPOT)' : 'STANDBY'}
                    </span>
                    {sc.mttdSeconds !== null && (
                      <span className="text-slate-400 tabular-nums">· MTTD {sc.mttdSeconds}s</span>
                    )}
                    {sc.mttcSeconds !== null && (
                      <span className="text-emerald-300 tabular-nums">· MTTC {sc.mttcSeconds}s</span>
                    )}
                  </div>
                  <div className="text-sm font-bold text-slate-100">{sc.name}</div>
                  <div className="text-xs font-mono text-slate-400">
                    Rule: <span className="text-cyan-300">{sc.expectedBlueRule}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Playbook: <code className="text-slate-200">{sc.containmentAction}</code>
                  </div>
                  {sc.forensicNotes && (
                    <div>
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedScenarioId((prev) => (prev === sc.id ? null : sc.id))
                        }
                        className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {expandedScenarioId === sc.id ? (
                          <ChevronUp className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronDown className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {expandedScenarioId === sc.id
                            ? 'Hide Forensic IOC Notes'
                            : 'Expand Forensic IOC Notes'}
                        </span>
                      </button>
                      {expandedScenarioId === sc.id && (
                        <div className="mt-1.5 p-2.5 rounded-lg bg-slate-900 border border-sky-900/60 text-[11px] space-y-1">
                          <div className="font-mono text-[10px] text-sky-300">
                            {sc.telemetryFingerprint} · {sc.feedSource} · {sc.countryLabel}
                          </div>
                          <p className="text-slate-300 leading-relaxed">{sc.forensicNotes}</p>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div className="shrink-0">
                  {sc.blueContained ? (
                    <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/60 border border-emerald-800 text-emerald-300 font-mono font-bold text-xs">
                      <CheckCircle2 className="w-4 h-4" /> CONTAINED
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleBlueContain(sc)}
                      className="px-3.5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-mono font-bold text-xs flex items-center gap-1.5 transition-colors"
                    >
                      <ShieldCheck className="w-4 h-4" />
                      <span>Execute Blue Containment</span>
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* PURPLE TEAM CONSOLE */}
      {activeTeam === 'purple' && (
        <div className="bg-slate-900 border border-purple-900/60 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2 text-sm font-bold text-purple-200 font-mono">
              <GitCompare className="w-4 h-4 text-purple-400" />
              <span>PURPLE TEAM — RED-VS-BLUE ATT&amp;CK CORRELATION &amp; DETECTION ENGINEERING</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Close detection gaps in real time across firewalls, SATCOM/AIS, PQC &amp; PAM
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                  <th className="py-2.5 pr-3">MITRE Technique &amp; Scenario</th>
                  <th className="py-2.5 px-3">Red Status</th>
                  <th className="py-2.5 px-3">Blue Detection</th>
                  <th className="py-2.5 px-3">Blue Prevention</th>
                  <th className="py-2.5 pl-3 text-right">Purple Engineering Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scenarios.map((sc) => (
                  <tr key={sc.id} className="hover:bg-slate-950/60 transition-colors">
                    <td className="py-3 pr-3 align-top">
                      <div className="font-bold text-slate-100">
                        <span className="text-purple-300">{sc.mitreId}</span> · {sc.name}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {sc.targetEnclave} · Rule: {sc.expectedBlueRule}
                      </div>
                      {(() => {
                        const cw = resolveFrameworkCrosswalk(
                          `${sc.mitreId} ${sc.tactic}`,
                          sc.targetEnclave,
                          '',
                          lang === 'fr' ? 'fr' : 'en'
                        );
                        return (
                          <div className="text-[10px] font-mono mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                            <span className="text-cyan-300">
                              {cw.mitreMatrix} {cw.mitreTacticId}
                            </span>
                            <span className="text-slate-600">·</span>
                            <span className="text-sky-300">
                              CSF {cw.nistCsfFunction} ({cw.nistCsfCategory})
                            </span>
                            <span className="text-slate-600">·</span>
                            <span className="text-emerald-300">
                              800-53: {cw.nist80053Controls.slice(0, 3).join(', ')}
                            </span>
                            <span className="text-slate-600">·</span>
                            <span className="text-amber-300">{cw.ebiosRmWorkshop}</span>
                          </div>
                        );
                      })()}
                      {sc.forensicNotes && (
                        <div className="mt-1">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedScenarioId((prev) => (prev === sc.id ? null : sc.id))
                            }
                            className="text-[10px] text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
                          >
                            {expandedScenarioId === sc.id ? (
                              <ChevronUp className="w-3 h-3" />
                            ) : (
                              <ChevronDown className="w-3 h-3" />
                            )}
                            <span>
                              {expandedScenarioId === sc.id
                                ? 'Hide Forensic Telemetry'
                                : 'Forensic IOC Telemetry'}
                            </span>
                          </button>
                          {expandedScenarioId === sc.id && (
                            <div className="mt-1.5 p-2 rounded bg-slate-950 border border-purple-900/60 text-[10px] text-slate-300 font-sans leading-relaxed space-y-1">
                              <div className="font-mono text-purple-300">
                                {sc.telemetryFingerprint} · {sc.feedSource} · {sc.countryLabel}
                              </div>
                              <div>{sc.forensicNotes}</div>
                              {sc.purpleGapHypothesis && (
                                <div className="text-amber-300">
                                  Purple Gap Hypothesis: {sc.purpleGapHypothesis}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 align-top whitespace-nowrap">
                      {sc.redExecuted ? (
                        <span className="text-rose-400 font-bold">EXECUTED</span>
                      ) : (
                        <span className="text-slate-500">PENDING</span>
                      )}
                    </td>
                    <td className="py-3 px-3 align-top whitespace-nowrap">
                      {sc.blueDetected ? (
                        <span className="text-emerald-400 font-bold tabular-nums">
                          DETECTED ({sc.mttdSeconds ?? 1.8}s)
                        </span>
                      ) : sc.redExecuted ? (
                        <span className="text-amber-400 font-bold inline-flex items-center gap-1">
                          <AlertTriangle className="w-3.5 h-3.5" /> BLIND SPOT
                        </span>
                      ) : (
                        <span className="text-slate-500">UNTESTED</span>
                      )}
                    </td>
                    <td className="py-3 px-3 align-top whitespace-nowrap">
                      {sc.blueContained ? (
                        <span className="text-sky-300 font-bold tabular-nums">
                          CONTAINED ({sc.mttcSeconds ?? 3.4}s)
                        </span>
                      ) : (
                        <span className="text-slate-400">OPEN</span>
                      )}
                    </td>
                    <td className="py-3 pl-3 align-top text-right whitespace-nowrap">
                      {sc.blueDetected && sc.blueContained ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> VERIFIED
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handlePurpleCloseGap(sc)}
                          className="px-2.5 py-1.5 rounded bg-purple-600 hover:bg-purple-500 text-white font-bold text-[11px] inline-flex items-center gap-1 transition-colors"
                        >
                          <Wrench className="w-3 h-3" />
                          <span>Deploy Detection &amp; Block Rule</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* IAM & PAM Zero-Day & Vulnerability Matrix for Red, Purple & Blue Teams */}
      <IamPamZeroDayTriTeamPanel activeTeamMode={activeTeam} />

      {/* Complete MITRE ATT&CK (Enterprise 14 + ICS 12 + Mobile 12) × NIST CSF 2.0 × SP 800-53 × ANSSI EBIOS-RM Matrix */}
      <MitreNistEbiosCoverageMatrix
        coveredTacticIds={frameworkCoverageSets.covered}
        validatedTacticIds={frameworkCoverageSets.validated}
      />

      {/* Legal Red · Purple · Blue Team Command SOC Governance & RoE */}
      <LegalRedPurpleBlueGovernance />

      {/* Live Shared Exercise Telemetry Feed */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2.5">
        <div className="flex items-center justify-between text-xs font-mono border-b border-slate-800 pb-2">
          <span className="font-bold text-slate-200 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>UNIFIED RED · PURPLE · BLUE EXERCISE EVENT LOG</span>
          </span>
          <span className="text-slate-500">{logs.length} events</span>
        </div>
        <div className="space-y-1.5 max-h-44 overflow-y-auto font-mono text-[11px]">
          {logs.map((entry) => (
            <div key={entry.id} className="flex items-start gap-2.5 text-slate-300">
              <span className="text-slate-500 shrink-0 tabular-nums">{entry.timestampUtc}</span>
              <span
                className={`font-bold shrink-0 w-14 ${
                  entry.team === 'RED'
                    ? 'text-rose-400'
                    : entry.team === 'BLUE'
                      ? 'text-sky-400'
                      : 'text-purple-400'
                }`}
              >
                [{entry.team}]
              </span>
              <span className="text-slate-400 shrink-0">{entry.scenarioId}</span>
              <span className="text-slate-200">{entry.message}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
