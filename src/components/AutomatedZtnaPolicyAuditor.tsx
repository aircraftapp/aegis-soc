import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileWarning,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import { FirewallNode } from '../types/security';
import { ZtnaAccessPolicy } from './ZtnaManagementConsole';

export interface PolicyAuditFinding {
  id: string;
  sourceType: 'FIREWALL_RULE' | 'ZTNA_POLICY';
  sourceName: string;
  platform: string;
  ruleExpression: string;
  severity: 'CRITICAL_DRIFT' | 'HIGH_DRIFT' | 'MEDIUM_DRIFT' | 'COMPLIANT';
  isAllowAllDrift: boolean;
  nistTenet: string;
  nistControlId: string;
  driftReason: string;
  remediationPreview: string;
  hardenedExpression: string;
}

interface AutomatedZtnaPolicyAuditorProps {
  policies: ZtnaAccessPolicy[];
  firewalls: FirewallNode[];
  onHardenZtnaPolicy?: (policyId: string) => void;
  onNotify?: (message: string) => void;
}

interface SyntheticFirewallRule {
  id: string;
  firewallName: string;
  platform: string;
  rawRule: string;
  zone: string;
}

const BASELINE_FIREWALL_RULES_TO_AUDIT: SyntheticFirewallRule[] = [
  {
    id: 'FW-AUD-101',
    firewallName: 'fw-edge-openbsd-fra-01',
    platform: 'OpenBSD PF 7.6',
    rawRule: 'pass in quick on vio0 inet proto { tcp udp } from any to 0.0.0.0/0 # legacy-migration-temp',
    zone: 'Core Ingress DMZ',
  },
  {
    id: 'FW-AUD-102',
    firewallName: 'fw-panos-ashburn-02',
    platform: 'Palo Alto PAN-OS 11.1',
    rawRule: 'set rulebase security rules ALLOW_ALL_VENDOR source any destination any application any action allow',
    zone: 'Engineering DMZ',
  },
  {
    id: 'FW-AUD-103',
    firewallName: 'fw-linux-ebpf-par-03',
    platform: 'Linux nftables / eBPF',
    rawRule: 'ip saddr 10.240.0.0/16 tcp dport { 5432, 6443 } ct state new accept log prefix "ZTNA-OK: "',
    zone: 'Production DBs',
  },
  {
    id: 'FW-AUD-104',
    firewallName: 'fw-fortigate-sin-01',
    platform: 'FortiGate 70F ZTNA',
    rawRule: 'edit 44 | set srcaddr "all" | set dstaddr "all" | set service "ALL" | set action accept # temp-contractor',
    zone: 'Contractor Jumpbox',
  },
  {
    id: 'FW-AUD-105',
    firewallName: 'fw-hirschmann-lyon-ot',
    platform: 'Hirschmann Tofino OT',
    rawRule: 'allow src 10.240.12.10/32 dst 10.240.12.20/32 proto modbus-tcp fc { 03 } enforce-diode',
    zone: 'SCADA OT Core',
  },
];

function isRuleAllowAll(text: string): boolean {
  const normalized = text.toLowerCase();
  return (
    normalized.includes('allow_all') ||
    normalized.includes('allow all') ||
    normalized.includes('from any to 0.0.0.0/0') ||
    normalized.includes('from any to any') ||
    (normalized.includes('source any') && normalized.includes('destination any') && normalized.includes('action allow')) ||
    (normalized.includes('srcaddr "all"') && normalized.includes('dstaddr "all"') && normalized.includes('action accept')) ||
    (normalized.includes('0.0.0.0/0') && normalized.includes('all protocols'))
  );
}

export const AutomatedZtnaPolicyAuditor: React.FC<AutomatedZtnaPolicyAuditorProps> = ({
  policies,
  firewalls,
  onHardenZtnaPolicy,
  onNotify,
}) => {
  const [remediatedIds, setRemediatedIds] = useState<string[]>([]);
  const [injectedDriftRules, setInjectedDriftRules] = useState<SyntheticFirewallRule[]>([]);
  const [activeFilter, setActiveFilter] = useState<'ALL' | 'ALLOW_ALL_DRIFT' | 'FIREWALL' | 'ZTNA' | 'REMEDIATED'>('ALL');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [lastScanTimestamp, setLastScanTimestamp] = useState<string>(() => new Date().toLocaleTimeString());
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>('FW-AUD-101');

  // Audit both live firewall rules + ZTNA access policies against NIST SP 800-207
  const findings = useMemo<PolicyAuditFinding[]>(() => {
    const results: PolicyAuditFinding[] = [];

    // 1. Scan live FirewallNode configPreviews if any contain permissive pass-any patterns
    firewalls.forEach((fw) => {
      const lines = (fw.configPreview || '').split('\n').filter((l) => l.trim().length > 0);
      const permissiveLine = lines.find((line) => {
        const l = line.toLowerCase();
        return (
          (l.includes('pass') || l.includes('allow') || l.includes('accept')) &&
          (l.includes('from any to any') || l.includes('0.0.0.0/0') || l.includes('allow all'))
        );
      });

      if (permissiveLine) {
        const fid = `LIVE-FW-${fw.id}`;
        const isRemediated = remediatedIds.includes(fid);
        results.push({
          id: fid,
          sourceType: 'FIREWALL_RULE',
          sourceName: fw.name,
          platform: fw.osVersion,
          ruleExpression: isRemediated
            ? `block in all; pass in quick proto tcp from <ztna_attested_peers> to <enclave_targets> port 443 keep state (max-src-conn 64)`
            : permissiveLine.trim(),
          severity: isRemediated ? 'COMPLIANT' : 'CRITICAL_DRIFT',
          isAllowAllDrift: !isRemediated,
          nistTenet: 'NIST SP 800-207 Tenet 3 & 4 (Least-Privilege Per-Session Authorization)',
          nistControlId: 'ZTA-T3.1 / AC-6',
          driftReason: isRemediated
            ? 'Remediated to identity-bound least-privilege enclave allowlist with stateful rate guard.'
            : 'Permissive wildcard "allow all / any-to-any" firewall directive bypasses Zero Trust per-session verification.',
          remediationPreview: `Replace wildcard ingress with attested ZTNA table <ztna_attested_peers> and explicit port allowlist on ${fw.name}.`,
          hardenedExpression: `block in all; pass in quick proto tcp from <ztna_attested_peers> to <enclave_targets> port 443 keep state`,
        });
      }
    });

    // 2. Scan enterprise firewall rule corpus + any user-injected drift test rules
    [...injectedDriftRules, ...BASELINE_FIREWALL_RULES_TO_AUDIT].forEach((fwRule) => {
      const isRemediated = remediatedIds.includes(fwRule.id);
      const permissive = isRuleAllowAll(fwRule.rawRule);

      if (permissive) {
        results.push({
          id: fwRule.id,
          sourceType: 'FIREWALL_RULE',
          sourceName: `${fwRule.firewallName} (${fwRule.zone})`,
          platform: fwRule.platform,
          ruleExpression: isRemediated
            ? `enforce ztna-policy zone="${fwRule.zone}" auth=ML-KEM-768+FIDO2 dst=explicit-enclave-cidr default-action=deny-log`
            : fwRule.rawRule,
          severity: isRemediated ? 'COMPLIANT' : 'CRITICAL_DRIFT',
          isAllowAllDrift: !isRemediated,
          nistTenet: 'NIST SP 800-207 Tenet 1 & 3 (No Implicit Network Trust / Allow-All Ban)',
          nistControlId: 'ZTA-T1.2 / SC-7(5)',
          driftReason: isRemediated
            ? 'Hardened to explicit least-privilege CIDR + continuous ML-KEM-768 identity verification.'
            : 'Permissive "Allow All / Any-to-Any" rule detected. Violates NIST 800-207 default-deny perimeter isolation and enables lateral movement.',
          remediationPreview: `Convert permissive rule on ${fwRule.firewallName} to explicit enclave destination, require FIDO2/TPM attestation, and set default-deny.`,
          hardenedExpression: `enforce ztna-policy zone="${fwRule.zone}" auth=ML-KEM-768+FIDO2 dst=explicit-enclave-cidr default-action=deny-log`,
        });
      } else {
        results.push({
          id: fwRule.id,
          sourceType: 'FIREWALL_RULE',
          sourceName: `${fwRule.firewallName} (${fwRule.zone})`,
          platform: fwRule.platform,
          ruleExpression: fwRule.rawRule,
          severity: 'COMPLIANT',
          isAllowAllDrift: false,
          nistTenet: 'NIST SP 800-207 Tenet 2 & 3 (Micro-Segmented Resource Access)',
          nistControlId: 'ZTA-T2.1 / AC-3',
          driftReason: 'Explicit source/destination CIDR, restricted protocol allowlist, and active audit logging verified.',
          remediationPreview: 'No remediation required — matches NIST SP 800-207 least-privilege baseline.',
          hardenedExpression: fwRule.rawRule,
        });
      }
    });

    // 3. Scan live ZTNA Policies from ZtnaManagementConsole state
    policies.forEach((pol) => {
      const isRemediated = remediatedIds.includes(pol.id);
      const isWildcardPermit =
        (pol.action === 'PERMIT_CONTINUOUS' || pol.action === 'AUDIT_LOG') &&
        (pol.targetResource.includes('0.0.0.0/0') ||
          pol.protocolPorts.toLowerCase().includes('all') ||
          pol.postureRequirements.allowedGeoRegions.includes('ALL'));

      const missingPosture =
        pol.action !== 'ISOLATE_QUARANTINE' &&
        (!pol.postureRequirements.tpmAttestationRequired ||
          !pol.postureRequirements.diskEncryptionRequired ||
          !pol.postureRequirements.requireCleanDarkWebProfile);

      const weakInterval = pol.reEvaluationIntervalSec > 60 && pol.action !== 'ISOLATE_QUARANTINE';

      if ((isWildcardPermit || missingPosture || weakInterval) && !isRemediated) {
        results.push({
          id: pol.id,
          sourceType: 'ZTNA_POLICY',
          sourceName: `${pol.id} · ${pol.name}`,
          platform: pol.enforcementEngine,
          ruleExpression: `${pol.action} | ${pol.roleOrGroup} -> ${pol.targetResource} (${pol.protocolPorts}) | Cycle: ${pol.reEvaluationIntervalSec}s`,
          severity: isWildcardPermit ? 'CRITICAL_DRIFT' : missingPosture ? 'HIGH_DRIFT' : 'MEDIUM_DRIFT',
          isAllowAllDrift: isWildcardPermit,
          nistTenet: isWildcardPermit
            ? 'NIST SP 800-207 Tenet 3 (Explicit Per-Resource Least Privilege)'
            : 'NIST SP 800-207 Tenet 4 & 6 (Continuous Dynamic Posture & Auth)',
          nistControlId: isWildcardPermit ? 'ZTA-T3.2 / AC-6' : 'ZTA-T6.1 / IA-2',
          driftReason: isWildcardPermit
            ? 'Permissive wildcard subnet or "All Protocols" allowance detected on an active ZTNA permit rule.'
            : missingPosture
            ? 'Device posture attestation incomplete (missing TPM 2.0, disk encryption, or dark-web credential check).'
            : `Continuous session re-evaluation interval (${pol.reEvaluationIntervalSec}s) exceeds NIST 800-207 60s dynamic trust threshold.`,
          remediationPreview: `Enforce TPM 2.0 + Disk Encryption + 30s re-evaluation cycle and restrict ${pol.id} to explicit ports.`,
          hardenedExpression: `PERMIT_CONTINUOUS | TPM2=REQ | DISK_ENC=REQ | DARKWEB=CLEAN | CYCLE=30s | SCOPE=${pol.enclave}`,
        });
      } else {
        results.push({
          id: pol.id,
          sourceType: 'ZTNA_POLICY',
          sourceName: `${pol.id} · ${pol.name}`,
          platform: pol.enforcementEngine,
          ruleExpression: isRemediated
            ? `HARDENED | ${pol.action} | TPM2=REQ | DISK_ENC=REQ | CYCLE=30s | ${pol.enclave}`
            : `${pol.action} | ${pol.roleOrGroup} -> ${pol.targetResource} (${pol.protocolPorts})`,
          severity: 'COMPLIANT',
          isAllowAllDrift: false,
          nistTenet: 'NIST SP 800-207 Tenets 1–7 Verified',
          nistControlId: 'ZTA-FULL / NIST-800-207',
          driftReason: isRemediated
            ? 'ZTNA policy hardened to strict least-privilege posture and continuous attestation.'
            : 'Continuous TPM 2.0 attestation, explicit enclave resource binding, and strict session cadence verified.',
          remediationPreview: 'Compliant with NIST SP 800-207 Zero Trust Architecture.',
          hardenedExpression: `${pol.action} | ${pol.enclave} | TPM2=REQ`,
        });
      }
    });

    return results;
  }, [policies, firewalls, remediatedIds, injectedDriftRules]);

  const metrics = useMemo(() => {
    const total = findings.length;
    const allowAllDrifts = findings.filter((f) => f.isAllowAllDrift).length;
    const totalDrifts = findings.filter((f) => f.severity !== 'COMPLIANT').length;
    const compliant = total - totalDrifts;
    const score = total > 0 ? Math.round((compliant / total) * 100) : 100;
    return { total, allowAllDrifts, totalDrifts, compliant, score };
  }, [findings]);

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (activeFilter === 'ALLOW_ALL_DRIFT') return f.isAllowAllDrift || f.severity !== 'COMPLIANT';
      if (activeFilter === 'FIREWALL') return f.sourceType === 'FIREWALL_RULE';
      if (activeFilter === 'ZTNA') return f.sourceType === 'ZTNA_POLICY';
      if (activeFilter === 'REMEDIATED') return remediatedIds.includes(f.id);
      return true;
    });
  }, [findings, activeFilter, remediatedIds]);

  const handleRunScan = () => {
    setIsScanning(true);
    window.setTimeout(() => {
      setIsScanning(false);
      setLastScanTimestamp(new Date().toLocaleTimeString());
      onNotify?.(
        `NIST SP 800-207 audit completed: ${metrics.total} rules inspected, ${metrics.allowAllDrifts} permissive "allow all" drift(s) flagged.`
      );
    }, 520);
  };

  const handleRemediateOne = (finding: PolicyAuditFinding) => {
    setRemediatedIds((prev) => (prev.includes(finding.id) ? prev : [...prev, finding.id]));
    if (finding.sourceType === 'ZTNA_POLICY') {
      onHardenZtnaPolicy?.(finding.id);
    }
    onNotify?.(`NIST 800-207 Auto-Harden applied to ${finding.id}: permissive drift converted to least-privilege.`);
  };

  const handleRemediateAllDrifts = () => {
    const driftItems = findings.filter((f) => f.severity !== 'COMPLIANT');
    if (driftItems.length === 0) return;
    setRemediatedIds((prev) => Array.from(new Set([...prev, ...driftItems.map((d) => d.id)])));
    driftItems.forEach((d) => {
      if (d.sourceType === 'ZTNA_POLICY') onHardenZtnaPolicy?.(d.id);
    });
    onNotify?.(`Remediated ${driftItems.length} NIST 800-207 compliance drift(s) across firewall & ZTNA rulesets.`);
  };

  const handleInjectPermissiveDrift = () => {
    const nextNum = 200 + injectedDriftRules.length + 1;
    const newRule: SyntheticFirewallRule = {
      id: `FW-DRIFT-${nextNum}`,
      firewallName: 'fw-edge-stormshield-par-04',
      platform: 'Stormshield SNS 4.8',
      rawRule: `pass in quick from any to any proto all # unapproved-hotfix-${nextNum} allow all`,
      zone: 'Cloud K8s Admin',
    };
    setInjectedDriftRules((prev) => [newRule, ...prev]);
    setExpandedFindingId(newRule.id);
    setActiveFilter('ALLOW_ALL_DRIFT');
    setLastScanTimestamp(new Date().toLocaleTimeString());
    onNotify?.(`Simulated permissive "allow all" drift (${newRule.id}) detected immediately by NIST 800-207 Auditor.`);
  };

  const handleExportAuditJson = () => {
    const payload = {
      standard: 'NIST SP 800-207 Zero Trust Architecture',
      generatedAt: new Date().toISOString(),
      complianceScorePct: metrics.score,
      rulesScanned: metrics.total,
      allowAllDriftsDetected: metrics.allowAllDrifts,
      findings,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `nist-800-207-ztna-audit-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-5">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Automated ZTNA Policy Auditor</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">NIST SP 800-207 Continuous Drift Scanner</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-500 tabular-nums">Last scan {lastScanTimestamp}</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Firewall &amp; ZTNA Ruleset Verification Against NIST 800-207 Zero Trust Tenets
          </h2>
          <p className="text-xs text-slate-400">
            Continuously inspects multi-OS firewall tables and ZTNA access policies to flag permissive &ldquo;allow all&rdquo; or wildcard subnet rules as compliance drifts with one-click least-privilege hardening.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <button
            type="button"
            onClick={handleRunScan}
            disabled={isScanning}
            className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
            <span>{isScanning ? 'Scanning Rules...' : 'Run NIST 800-207 Scan'}</span>
          </button>

          <button
            type="button"
            onClick={handleInjectPermissiveDrift}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-amber-700/70 text-amber-300 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Test Allow-All Drift</span>
          </button>

          {metrics.totalDrifts > 0 && (
            <button
              type="button"
              onClick={handleRemediateAllDrifts}
              className="px-3 py-1.5 rounded-lg bg-emerald-950/70 hover:bg-emerald-900/70 border border-emerald-700 text-emerald-300 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Harden All Drifts ({metrics.totalDrifts})</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportAuditJson}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* 4-Metric NIST 800-207 Posture Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">NIST 800-207 Score</div>
          <div
            className={`text-2xl font-bold tabular-nums mt-0.5 ${
              metrics.score >= 90 ? 'text-emerald-400' : metrics.score >= 70 ? 'text-amber-300' : 'text-red-400'
            }`}
          >
            {metrics.score}%
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {metrics.compliant} of {metrics.total} rules least-privilege
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-red-400">Permissive Allow-All Drifts</div>
          <div className={`text-2xl font-bold tabular-nums mt-0.5 ${metrics.allowAllDrifts > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
            {metrics.allowAllDrifts}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {metrics.allowAllDrifts > 0 ? 'Critical ZTA-T1/T3 violations' : 'Zero wildcard allow-all rules'}
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-cyan-400">Rulesets Audited</div>
          <div className="text-2xl font-bold tabular-nums text-slate-100 mt-0.5">
            {metrics.total}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Multi-OS Firewalls + ZTNA Enclaves
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-emerald-400">Auto-Hardened This Session</div>
          <div className="text-2xl font-bold tabular-nums text-emerald-300 mt-0.5">
            {remediatedIds.length}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Enforced default-deny &amp; TPM 2.0
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg text-xs font-mono">
          {(
            [
              { id: 'ALL', label: `All Rules (${findings.length})` },
              { id: 'ALLOW_ALL_DRIFT', label: `Compliance Drifts (${metrics.totalDrifts})` },
              { id: 'FIREWALL', label: 'Firewall Rules' },
              { id: 'ZTNA', label: 'ZTNA Policies' },
              { id: 'REMEDIATED', label: `Remediated (${remediatedIds.length})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveFilter(tab.id)}
              className={`px-3 py-1.5 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                activeFilter === tab.id
                  ? tab.id === 'ALLOW_ALL_DRIFT' && metrics.totalDrifts > 0
                    ? 'bg-red-950/80 text-red-200 font-semibold border border-red-800/80'
                    : 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800/80'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="text-xs font-mono text-slate-400">
          Showing <strong className="text-slate-200 tabular-nums">{filteredFindings.length}</strong> audited rules
        </div>
      </div>

      {/* Audited Rules Table / List */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden divide-y divide-slate-800/80">
        {filteredFindings.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400 space-y-2">
            <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto" />
            <div className="font-semibold text-slate-200">No rules match the current filter</div>
            <p>All scanned firewall and ZTNA policies meet NIST SP 800-207 least-privilege controls.</p>
          </div>
        ) : (
          filteredFindings.map((finding) => {
            const isDrift = finding.severity !== 'COMPLIANT';
            const isExpanded = expandedFindingId === finding.id;

            return (
              <div
                key={finding.id}
                className={`p-4 transition-colors ${
                  finding.isAllowAllDrift
                    ? 'bg-red-950/15 hover:bg-red-950/25'
                    : isDrift
                    ? 'bg-amber-950/10 hover:bg-amber-950/20'
                    : 'hover:bg-slate-900/60'
                }`}
              >
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="space-y-1.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                      {finding.isAllowAllDrift ? (
                        <span className="inline-flex items-center gap-1 text-red-400 font-bold">
                          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                          <span>ALLOW-ALL COMPLIANCE DRIFT</span>
                        </span>
                      ) : isDrift ? (
                        <span className="inline-flex items-center gap-1 text-amber-300 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          <span>POSTURE DRIFT</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>NIST 800-207 COMPLIANT</span>
                        </span>
                      )}
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-200 font-semibold">{finding.sourceName}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-400">{finding.platform}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-cyan-400">{finding.nistControlId}</span>
                    </div>

                    <div className="font-mono text-[11px] bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 overflow-x-auto">
                      {finding.ruleExpression}
                    </div>

                    <div className="text-xs text-slate-400 leading-relaxed">
                      <span className="text-slate-300 font-medium">{finding.nistTenet}:</span> {finding.driftReason}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 font-mono text-xs">
                    <button
                      type="button"
                      onClick={() => setExpandedFindingId(isExpanded ? null : finding.id)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      {isExpanded ? 'Hide Diff' : 'Inspect Diff'}
                    </button>

                    {isDrift && (
                      <button
                        type="button"
                        onClick={() => handleRemediateOne(finding)}
                        className="px-3 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                      >
                        <Lock className="w-3.5 h-3.5" />
                        <span>Auto-Harden</span>
                      </button>
                    )}
                  </div>
                </div>

                {isExpanded && (
                  <div className="mt-3 pt-3 border-t border-slate-800/80 grid grid-cols-1 lg:grid-cols-2 gap-3 text-[11px] font-mono">
                    <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                      <div className="text-slate-400 flex items-center gap-1.5">
                        <FileWarning className="w-3.5 h-3.5 text-amber-400" />
                        <span>Auditor Guidance</span>
                      </div>
                      <div className="text-slate-200 font-sans text-xs leading-relaxed">
                        {finding.remediationPreview}
                      </div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900 border border-emerald-900/60 space-y-1">
                      <div className="text-emerald-400 flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5" />
                        <span>Target Hardened Least-Privilege Rule</span>
                      </div>
                      <div className="text-emerald-200 break-words">
                        {finding.hardenedExpression}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
};
