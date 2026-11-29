import React, { useMemo, useState } from 'react';
import {
  EyeOff,
  RefreshCw,
  ShieldAlert,
  KeyRound,
  AlertTriangle,
  CheckCircle2,
  ArrowUpRight,
  Terminal,
  Lock,
} from 'lucide-react';

export interface SimulatedDarknetAlert {
  id: string;
  cveOrHandle: string;
  targetOs: 'OpenBSD' | 'FreeBSD' | 'Linux';
  intelCategory: 'LEAKED_CREDENTIALS' | 'ZERO_DAY_EXPLOIT' | 'EXPLOIT_BROKER_LISTING';
  simulatedChannel: string;
  title: string;
  redactedIndicator: string;
  cvssEquivalent: number;
  confidence: 'HIGH' | 'CRITICAL';
  observedUtc: string;
  summary: string;
  mitigationCommand: string;
  isEscalatedToZeroDay?: boolean;
  isCredentialRevoked?: boolean;
}

interface DarknetThreatIntelModuleProps {
  onEscalateToZeroDay: (alert: SimulatedDarknetAlert) => void;
}

const INITIAL_SIMULATED_DARKNET_ALERTS: SimulatedDarknetAlert[] = [
  {
    id: 'dn-sim-openbsd-01',
    cveOrHandle: 'DN-0DAY-OBSD-2026-881',
    targetOs: 'OpenBSD',
    intelCategory: 'ZERO_DAY_EXPLOIT',
    simulatedChannel: 'Simulated Hidden-Service Relay #04 (Exploit Broker Feed)',
    title: 'Simulated Hidden-Service Listing: OpenBSD 7.6 PF State Sync & iked Pre-Auth Crash PoC',
    redactedIndicator: 'Seller Handle: [SIMULATED-BROKER-77] · Asking: 4.5 XMR · SHA256: 9f4c...e21b',
    cvssEquivalent: 9.5,
    confidence: 'CRITICAL',
    observedUtc: '2026-11-29T10:12:00Z',
    summary:
      'Simulated hidden-service monitor flagged an unverified exploit listing claiming pre-authentication memory corruption against unpatched OpenBSD 7.6 IKEv2/PF border nodes.',
    mitigationCommand:
      'syspatch && pfctl -f /etc/pf.conf && rcctl restart iked && echo "scrub in all" >> /etc/pf.conf',
  },
  {
    id: 'dn-sim-linux-cred-02',
    cveOrHandle: 'DN-CRED-LNX-2026-412',
    targetOs: 'Linux',
    intelCategory: 'LEAKED_CREDENTIALS',
    simulatedChannel: 'Simulated Hidden-Service Relay #02 (Stealer Log Watch)',
    title: 'Simulated Credential Dump: Redacted Linux SSH Bastion & WireGuard Peer Config Bundle',
    redactedIndicator: 'Redacted User: ops-linux-***@***.eu · Key ID: ssh-ed25519 AAAAC3...REDACTED',
    cvssEquivalent: 9.2,
    confidence: 'CRITICAL',
    observedUtc: '2026-11-29T09:38:00Z',
    summary:
      'Simulated darknet stealer-log index matched a synthetic credential pattern resembling a Linux bastion administrator SSH key and WireGuard peer configuration.',
    mitigationCommand:
      'wg set wg0 peer <REDACTED_PUBKEY> remove && ssh-keygen -R bastion-eu && passwd -l ops-linux-legacy',
  },
  {
    id: 'dn-sim-linux-0day-03',
    cveOrHandle: 'DN-0DAY-LNX-2026-904',
    targetOs: 'Linux',
    intelCategory: 'EXPLOIT_BROKER_LISTING',
    simulatedChannel: 'Simulated Hidden-Service Relay #07 (Kernel Exploit Market)',
    title: 'Simulated Kernel LPE Chatter: Linux 6.11 nf_tables / eBPF Ring-Buffer Race Exploit',
    redactedIndicator: 'Target Kernel: Linux 6.8–6.11.x x86_64/ARM64 · Vector: unprivileged_bpf',
    cvssEquivalent: 9.6,
    confidence: 'CRITICAL',
    observedUtc: '2026-11-29T08:05:00Z',
    summary:
      'Simulated exploit broker chatter advertising a container-to-host privilege escalation chain targeting Linux 6.11 kernels with unprivileged eBPF enabled.',
    mitigationCommand:
      'sysctl -w kernel.unprivileged_bpf_disabled=2 && sysctl -w kernel.unprivileged_userns_clone=0 && apt-get install -y linux-image-6.12-lts',
  },
  {
    id: 'dn-sim-freebsd-cred-04',
    cveOrHandle: 'DN-CRED-FBSD-2026-119',
    targetOs: 'FreeBSD',
    intelCategory: 'LEAKED_CREDENTIALS',
    simulatedChannel: 'Simulated Hidden-Service Relay #01 (Initial Access Watch)',
    title: 'Simulated IAB Paste: FreeBSD IPFW Management API Token & TLS Client Key Fragment',
    redactedIndicator: 'Redacted Scope: gw-freebsd-*** · Token Prefix: aegis_tok_***REDACTED',
    cvssEquivalent: 8.7,
    confidence: 'HIGH',
    observedUtc: '2026-11-28T22:50:00Z',
    summary:
      'Simulated hidden-service paste detected an expired-format API token fragment referencing FreeBSD IPFW gateway telemetry; immediate token rotation advised.',
    mitigationCommand:
      'freebsd-update fetch install && service ipfw reload && aegis-ctl token revoke --all-legacy',
  },
];

const SIMULATED_SWEEP_DISCOVERIES: Omit<SimulatedDarknetAlert, 'id' | 'observedUtc'>[] = [
  {
    cveOrHandle: 'DN-0DAY-OBSD-2026-995',
    targetOs: 'OpenBSD',
    intelCategory: 'ZERO_DAY_EXPLOIT',
    simulatedChannel: 'Simulated Hidden-Service Relay #09 (Private Forum Feed)',
    title: 'New Simulated Zero-Day Alert: OpenSSH / OpenBSD 7.6 KEX Memory Exhaustion Exploit',
    redactedIndicator: 'Target: OpenBSD 7.6 / OpenSSH < 9.9p2 · Synthetic PoC Hash: 7a11...c809',
    cvssEquivalent: 9.7,
    confidence: 'CRITICAL',
    summary:
      'Freshly simulated hidden-service forum post describing a remote key-exchange state exhaustion attack targeting internet-facing OpenBSD SSH bastions.',
    mitigationCommand:
      'echo "MaxStartups 10:30:60" >> /etc/ssh/sshd_config && syspatch && rcctl restart sshd',
  },
  {
    cveOrHandle: 'DN-CRED-LNX-2026-778',
    targetOs: 'Linux',
    intelCategory: 'LEAKED_CREDENTIALS',
    simulatedChannel: 'Simulated Hidden-Service Relay #03 (Credential Leak Board)',
    title: 'New Simulated Leak Alert: Linux CI/CD Signing Vault Passphrase & Sudoers Exposure',
    redactedIndicator: 'Redacted Account: ci-signer-***@***.eu · Vault Ref: gpg-subkey-***REDACTED',
    cvssEquivalent: 9.4,
    confidence: 'CRITICAL',
    summary:
      'Simulated hidden-service credential scraper flagged a synthetic leaked CI/CD build credential targeting Linux SBOM firmware signing pipelines.',
    mitigationCommand:
      'gpg --gen-revoke <KEY_ID> && systemctl restart aegis-attestationd && pam_tally2 --reset',
  },
];

export const DarknetThreatIntelModule: React.FC<DarknetThreatIntelModuleProps> = ({
  onEscalateToZeroDay,
}) => {
  const [alerts, setAlerts] = useState<SimulatedDarknetAlert[]>(INITIAL_SIMULATED_DARKNET_ALERTS);
  const [categoryFilter, setCategoryFilter] = useState<
    'ALL' | 'LEAKED_CREDENTIALS' | 'ZERO_DAY_EXPLOIT' | 'EXPLOIT_BROKER_LISTING'
  >('ALL');
  const [osFilter, setOsFilter] = useState<'ALL' | 'OpenBSD' | 'Linux' | 'FreeBSD'>('ALL');
  const [isSweeping, setIsSweeping] = useState(false);
  const [sweepIndex, setSweepIndex] = useState(0);
  const [lastSweepUtc, setLastSweepUtc] = useState<string>('2026-11-29T10:15:00Z');
  const [notice, setNotice] = useState<string | null>(null);

  const showNotice = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice(null), 5000);
  };

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (categoryFilter !== 'ALL' && a.intelCategory !== categoryFilter) return false;
      if (osFilter !== 'ALL' && a.targetOs !== osFilter) return false;
      return true;
    });
  }, [alerts, categoryFilter, osFilter]);

  const counts = useMemo(() => {
    const creds = alerts.filter(
      (a) => a.intelCategory === 'LEAKED_CREDENTIALS' && !a.isCredentialRevoked
    ).length;
    const zeroDays = alerts.filter((a) => a.intelCategory !== 'LEAKED_CREDENTIALS').length;
    const escalated = alerts.filter((a) => a.isEscalatedToZeroDay).length;
    return { creds, zeroDays, escalated };
  }, [alerts]);

  const handleRunSimulatedSweep = () => {
    setIsSweeping(true);
    setTimeout(() => {
      const nowIso = new Date().toISOString();
      setLastSweepUtc(nowIso);
      if (sweepIndex < SIMULATED_SWEEP_DISCOVERIES.length) {
        const template = SIMULATED_SWEEP_DISCOVERIES[sweepIndex];
        const fresh: SimulatedDarknetAlert = {
          ...template,
          id: `dn-sim-sweep-${Date.now()}`,
          observedUtc: nowIso,
          isEscalatedToZeroDay: true,
        };
        setAlerts((prev) => [fresh, ...prev]);
        setSweepIndex((idx) => idx + 1);
        // Automatically push the newly discovered simulated darknet alert into ProactiveZeroDayIntelligence
        onEscalateToZeroDay(fresh);
        showNotice(
          `Simulated hidden-service sweep detected ${fresh.cveOrHandle} (${fresh.targetOs}) and pushed alert directly to the Zero-Day Alerts Panel.`
        );
      } else {
        showNotice(
          'Simulated hidden-service sweep completed: no additional new synthetic indicators detected across OpenBSD/Linux relays.'
        );
      }
      setIsSweeping(false);
    }, 750);
  };

  const handleEscalate = (alert: SimulatedDarknetAlert) => {
    setAlerts((prev) =>
      prev.map((a) => (a.id === alert.id ? { ...a, isEscalatedToZeroDay: true } : a))
    );
    onEscalateToZeroDay(alert);
    showNotice(
      `Escalated ${alert.cveOrHandle} (${alert.targetOs}) into Managed OS Zero-Day Alerts Panel & Cross-Reference Matrix.`
    );
  };

  const handleRevokeCreds = (alert: SimulatedDarknetAlert) => {
    setAlerts((prev) =>
      prev.map((a) => (a.id === alert.id ? { ...a, isCredentialRevoked: true } : a))
    );
    showNotice(
      `Credential rotation & token revocation playbook triggered for ${alert.cveOrHandle}.`
    );
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div>
          <div className="text-[11px] font-mono text-amber-300 flex items-center gap-1.5">
            <EyeOff className="w-3.5 h-3.5 shrink-0" />
            <span>
              DARKNET THREAT INTEL (SOC SIMULATION) · Synthetic Hidden-Service Relay · OpenBSD / Linux / FreeBSD
            </span>
          </div>
          <h2 className="text-sm font-bold text-slate-100 mt-1 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <span>Darknet Threat Intel — Simulated Hidden-Service Credential &amp; Zero-Day Monitor</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 max-w-3xl">
            Simulates hidden-service monitoring for leaked OpenBSD/Linux infrastructure credentials and zero-day exploit broker listings, escalating matched alerts directly into the Proactive Zero-Day Intelligence panel above.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <span className="text-[11px] font-mono text-slate-400 tabular-nums">
            Last sweep: {lastSweepUtc.slice(11, 19)} UTC
          </span>
          <button
            type="button"
            disabled={isSweeping}
            onClick={handleRunSimulatedSweep}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isSweeping ? 'animate-spin' : ''}`} />
            <span>{isSweeping ? 'Simulating Sweep...' : 'Simulate Hidden-Service Sweep'}</span>
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-slate-950 border border-cyan-700/80 text-cyan-200 text-xs font-mono flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {/* Compact Summary + Filter Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
          <span className="text-slate-400">
            Active Leaked Creds:{' '}
            <strong className={counts.creds > 0 ? 'text-rose-400' : 'text-emerald-400'}>
              {counts.creds}
            </strong>
          </span>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className="text-slate-400">
            Simulated 0-Day / Broker Listings:{' '}
            <strong className="text-amber-300">{counts.zeroDays}</strong>
          </span>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className="text-slate-400">
            Escalated to Zero-Day Panel:{' '}
            <strong className="text-cyan-300">{counts.escalated}</strong>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
            {(
              [
                { id: 'ALL', label: 'All Intel' },
                { id: 'LEAKED_CREDENTIALS', label: 'Leaked Creds' },
                { id: 'ZERO_DAY_EXPLOIT', label: '0-Day Exploits' },
                { id: 'EXPLOIT_BROKER_LISTING', label: 'Broker Listings' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setCategoryFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  categoryFilter === tab.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter simulated darknet alerts by OS"
            value={osFilter}
            onChange={(e) => setOsFilter(e.target.value as 'ALL' | 'OpenBSD' | 'Linux' | 'FreeBSD')}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All OS Targets</option>
            <option value="OpenBSD">OpenBSD</option>
            <option value="Linux">Linux</option>
            <option value="FreeBSD">FreeBSD</option>
          </select>
        </div>
      </div>

      {/* Simulated Darknet Alert Feed */}
      <div className="divide-y divide-slate-800 border border-slate-800 rounded-xl bg-slate-950">
        {filteredAlerts.map((alert) => {
          const isCred = alert.intelCategory === 'LEAKED_CREDENTIALS';
          return (
            <div
              key={alert.id}
              className="p-4 flex flex-col lg:flex-row lg:items-start justify-between gap-4"
            >
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                  <span className="font-bold text-rose-400">{alert.cveOrHandle}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="font-semibold text-cyan-300">{alert.targetOs}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className={isCred ? 'text-amber-300' : 'text-rose-300'}>
                    {isCred
                      ? 'Leaked Credentials'
                      : alert.intelCategory === 'ZERO_DAY_EXPLOIT'
                        ? 'Simulated 0-Day'
                        : 'Exploit Broker'}
                  </span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="text-slate-400 tabular-nums">
                    Risk {alert.cvssEquivalent.toFixed(1)} · {alert.observedUtc.slice(0, 16).replace('T', ' ')} UTC
                  </span>
                </div>

                <div className="text-sm font-semibold text-slate-100">{alert.title}</div>

                <div className="text-[11px] font-mono text-slate-400">
                  {alert.simulatedChannel} —{' '}
                  <span className="text-amber-200">{alert.redactedIndicator}</span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed max-w-3xl">{alert.summary}</p>

                <div className="text-[11px] font-mono text-emerald-300 flex items-center gap-1.5 pt-0.5">
                  <Terminal className="w-3 h-3 shrink-0 text-emerald-400" />
                  <span className="truncate">{alert.mitigationCommand}</span>
                </div>
              </div>

              <div className="flex flex-wrap lg:flex-col items-stretch gap-2 shrink-0 min-w-[195px]">
                {alert.isEscalatedToZeroDay ? (
                  <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-cyan-800/80 text-cyan-300 text-xs font-mono inline-flex items-center justify-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span>In Zero-Day Panel</span>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleEscalate(alert)}
                    className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <span>Push to Zero-Day Panel</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}

                {isCred && (
                  alert.isCredentialRevoked ? (
                    <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-emerald-800/80 text-emerald-300 text-xs font-mono inline-flex items-center justify-center gap-1.5">
                      <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span>Creds Revoked</span>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleRevokeCreds(alert)}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-amber-700/70 text-amber-300 text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <KeyRound className="w-3.5 h-3.5" />
                      <span>Revoke &amp; Rotate Creds</span>
                    </button>
                  )
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div className="text-[11px] font-mono text-slate-500">
        Simulation Notice: Hidden-service scraping in this module is a safe, in-browser SOC simulation using redacted synthetic indicators for OpenBSD/Linux threat-response drills. No live Tor or .onion network connections are initiated.
      </div>
    </section>
  );
};
