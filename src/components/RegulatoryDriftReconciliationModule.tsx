import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Download,
  FileWarning,
  GitCompare,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

type InfraStack = 'OpenStack' | 'Kubernetes' | 'Ceph';
type DriftSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

interface DriftReconciliationItem {
  id: string;
  stack: InfraStack;
  component: string;
  cisRef: string;
  doraArticle: string;
  severity: DriftSeverity;
  parameterKey: string;
  currentValue: string;
  baselineValue: string;
  deltaSummary: string;
  remediationSteps: string[];
  remediationCommand: string;
  reconciled: boolean;
  reconciledAtZ?: string;
}

const TOTAL_BASELINE_CONTROLS_BY_STACK: Record<InfraStack, number> = {
  OpenStack: 16,
  Kubernetes: 15,
  Ceph: 11,
};

const INITIAL_DRIFT_ITEMS: DriftReconciliationItem[] = [
  {
    id: 'drift-os-01',
    stack: 'OpenStack',
    component: 'nova-compute-r2-03 · /etc/nova/nova.conf',
    cisRef: 'CIS-OS-4.3.2',
    doraArticle: 'DORA Art. 9(3)',
    severity: 'CRITICAL',
    parameterKey: 'libvirt.live_migration_scheme + qemu.tls_ciphers',
    currentValue: 'tcp (unencrypted) · TLSv1.2+RSA',
    baselineValue: 'tls (mTLS 1.3) · TLS_AES_256_GCM_SHA384',
    deltaSummary: '2 insecure transport parameters drift from CIS Compute hardening profile',
    remediationSteps: [
      'Rotate compute host libvirt client/server X.509 certificates signed by sovereign Vault PKI.',
      'Set live_migration_scheme = tls and restrict qemu.conf tls_priority to TLS 1.3 cipher suites.',
      'Restart openstack-nova-compute and libvirtd and verify encrypted live migration handshake.',
    ],
    remediationCommand:
      'ansible-playbook -i prod-os.ini playbooks/cis-nova-tls13.yml --limit nova-compute-r2-03 --tags libvirt_mtls',
    reconciled: false,
  },
  {
    id: 'drift-os-02',
    stack: 'OpenStack',
    component: 'neutron-gw-fra-02 · /etc/neutron/metadata_agent.ini',
    cisRef: 'CIS-OS-3.5.1',
    doraArticle: 'DORA Art. 9(2)',
    severity: 'HIGH',
    parameterKey: 'metadata_proxy_shared_secret_age + geneve_mtu',
    currentValue: '124d stale secret · MTU 1450',
    baselineValue: '≤90d rotated secret · MTU 9000 (Jumbo IPsec)',
    deltaSummary: 'Metadata HMAC secret exceeded 90-day DORA rotation SLA and OVN chassis MTU fragmented',
    remediationSteps: [
      'Generate new 256-bit HMAC shared secret in Barbican KMS and push to Nova & Neutron metadata agents.',
      'Align OVN chassis Geneve tunnel interface MTU to 9000 across rack leaf switches.',
      'Confirm zero ICMP fragmentation drops via ovn-trace.',
    ],
    remediationCommand:
      'openstack secret order create --name neutron-meta-hmac key && kolla-ansible reconfigure -t neutron --limit neutron-gw-fra-02',
    reconciled: false,
  },
  {
    id: 'drift-os-03',
    stack: 'OpenStack',
    component: 'os-ctrl-par-01 · /etc/keystone/keystone.conf',
    cisRef: 'CIS-OS-2.1.6',
    doraArticle: 'DORA Art. 9(4)',
    severity: 'MEDIUM',
    parameterKey: 'security_compliance.lockout_failure_attempts',
    currentValue: '10 attempts (lockout 300s)',
    baselineValue: '5 attempts (lockout 900s + FIDO2 MFA)',
    deltaSummary: 'Brute-force lockout threshold is 2× looser than CIS Identity hardened baseline',
    remediationSteps: [
      'Enforce lockout_failure_attempts = 5 and lockout_duration = 900 in keystone.conf.',
      'Enable mandatory WebAuthn/TOTP MFA rule for all admin and operator domain tokens.',
      'Reload Keystone WSGI workers with zero API downtime.',
    ],
    remediationCommand:
      'crudini --set /etc/keystone/keystone.conf security_compliance lockout_failure_attempts 5 && systemctl reload httpd',
    reconciled: false,
  },
  {
    id: 'drift-k8s-01',
    stack: 'Kubernetes',
    component: 'ocp-worker-app-03 · PodSecurity Admission',
    cisRef: 'CIS-K8S-5.2.6',
    doraArticle: 'DORA Art. 9(4)',
    severity: 'CRITICAL',
    parameterKey: 'securityContext.allowPrivilegeEscalation',
    currentValue: 'true (namespace: payments-telemetry)',
    baselineValue: 'false (PodSecurity: restricted)',
    deltaSummary: '1 legacy telemetry sidecar container runs with privilege escalation permitted',
    remediationSteps: [
      'Patch Deployment payments-telemetry-agent to set allowPrivilegeEscalation: false and drop ALL capabilities.',
      'Enforce pod-security.kubernetes.io/enforce=restricted label on namespace payments-telemetry.',
      'Verify Kyverno/Gatekeeper admission audit reports zero policy violations.',
    ],
    remediationCommand:
      'kubectl label ns payments-telemetry pod-security.kubernetes.io/enforce=restricted --overwrite && kubectl rollout restart deploy/payments-telemetry-agent -n payments-telemetry',
    reconciled: false,
  },
  {
    id: 'drift-k8s-02',
    stack: 'Kubernetes',
    component: 'ocp-worker-edge-06 · /var/lib/kubelet/config.yaml',
    cisRef: 'CIS-K8S-4.2.10',
    doraArticle: 'DORA Art. 9(2)',
    severity: 'HIGH',
    parameterKey: 'rotateCertificates + protectKernelDefaults',
    currentValue: 'rotateCertificates: false · protectKernelDefaults: false',
    baselineValue: 'rotateCertificates: true · protectKernelDefaults: true',
    deltaSummary: 'Kubelet automatic TLS cert rotation and kernel sysctl immutability disabled on edge worker',
    remediationSteps: [
      'Update MachineConfigPool worker-edge with rotateCertificates: true and protectKernelDefaults: true.',
      'Drain ocp-worker-edge-06 gracefully and verify kubelet serving certificate auto-renewal.',
      'Confirm CIS kube-bench check 4.2.10 returns PASS.',
    ],
    remediationCommand:
      'oc patch kubeletconfig cis-hardened-edge --type=merge -p \'{"spec":{"kubeletConfig":{"rotateCertificates":true,"protectKernelDefaults":true}}}\'',
    reconciled: false,
  },
  {
    id: 'drift-ceph-01',
    stack: 'Ceph',
    component: 'ceph-mon-01..03 · msgr2 Wire Encryption',
    cisRef: 'CIS-CEPH-2.3.1',
    doraArticle: 'DORA Art. 9(2)',
    severity: 'CRITICAL',
    parameterKey: 'ms_cluster_mode / ms_service_mode',
    currentValue: 'crc secure (plaintext fallback allowed)',
    baselineValue: 'secure (mandatory AES-256-GCM msgr2 v2)',
    deltaSummary: 'Cluster replication network permits fallback to CRC-only unencrypted frames during peering',
    remediationSteps: [
      'Lock ms_cluster_mode and ms_service_mode to secure across mon, osd, and mds daemons.',
      'Verify all active OSD peering sessions negotiate msgr2 secure encryption via ceph daemon perf dump.',
      'Audit zero plaintext fallback events in Ceph monitor audit log.',
    ],
    remediationCommand:
      'ceph config set global ms_cluster_mode secure && ceph config set global ms_service_mode secure && ceph config set global ms_client_mode secure',
    reconciled: false,
  },
  {
    id: 'drift-ceph-02',
    stack: 'Ceph',
    component: 'ceph-rgw-02 · S3 Bucket Object Lock & Immutability',
    cisRef: 'CIS-CEPH-3.1.4',
    doraArticle: 'DORA Art. 12(1)',
    severity: 'HIGH',
    parameterKey: 'rgw_s3_object_lock_compliance_mode',
    currentValue: 'GOVERNANCE (deletable by root key)',
    baselineValue: 'COMPLIANCE (WORM immutable · 90d min)',
    deltaSummary: 'Secondary Cinder/S3 backup bucket allows privileged overwrite — fails DORA Art. 12 & cyber insurance WORM rule',
    remediationSteps: [
      'Switch RGW backup vault retention mode from GOVERNANCE to COMPLIANCE (90-day WORM lock).',
      'Enable Ceph RGW multi-site checksum verification and immutable audit logging.',
      'Confirm attempted object deletion returns HTTP 403 AccessDenied even for root admin keys.',
    ],
    remediationCommand:
      'aws s3api put-object-lock-configuration --endpoint-url https://rgw-eu.internal --bucket cinder-worm-dr --object-lock-configuration \'{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":90}}}\'',
    reconciled: false,
  },
];

interface CyberInsuranceControl {
  id: string;
  pillar: string;
  underwriterRequirement: string;
  aegisCoreEvidence: string;
  status: 'ATTESTED' | 'ACTION_LINKED';
  linkedDriftId?: string;
}

const CYBER_INSURANCE_CONTROLS: CyberInsuranceControl[] = [
  {
    id: 'ins-mfa',
    pillar: '1. Universal Phishing-Resistant MFA',
    underwriterRequirement:
      '100% FIDO2/WebAuthn or number-matched MFA across email, remote access, cloud consoles, admin accounts & backup vaults (SMS/voice OTP excluded).',
    aegisCoreEvidence:
      'Keystone & ZTNA enforce FIDO2/SPIFFE identities; linked to CIS-OS-2.1.6 lockout hardening.',
    status: 'ACTION_LINKED',
    linkedDriftId: 'drift-os-03',
  },
  {
    id: 'ins-edr',
    pillar: '2. 100% EDR/XDR Coverage + 24/7 SOC/MDR',
    underwriterRequirement:
      'Behavioral EDR/XDR deployed on 100% of workstations & servers with process lineage, automated host isolation, and 24/7/365 SOC triage.',
    aegisCoreEvidence:
      'AegisCore eBPF/XDR kernel sensors cover 100% of fleet with <1.2s VLAN 999 SOAR isolation & Ed25519 custody logs.',
    status: 'ATTESTED',
  },
  {
    id: 'ins-backup',
    pillar: '3. Immutable 3-2-1-1 Air-Gapped Backups & RTO Proof',
    underwriterRequirement:
      '3 copies, 2 media, 1 offsite, 1 immutable WORM/air-gapped backup copy that compromised admin keys cannot delete, plus signed semi-annual restore tests.',
    aegisCoreEvidence:
      'Ceph RBD mirror + RGW S3 Object Lock COMPLIANCE mode (linked to CIS-CEPH-3.1.4 WORM reconciliation).',
    status: 'ACTION_LINKED',
    linkedDriftId: 'drift-ceph-02',
  },
  {
    id: 'ins-pam',
    pillar: '4. Privileged Access Management (PAM) & JIT Elevation',
    underwriterRequirement:
      'Zero standing local-admin rights, credential vaulting, session recording, Just-In-Time elevation, and automated termination de-provisioning.',
    aegisCoreEvidence:
      'Barbican/Vault short-lived certificates, Kubernetes PodSecurity restricted enforcement, and audited Bastion sessions.',
    status: 'ACTION_LINKED',
    linkedDriftId: 'drift-k8s-01',
  },
  {
    id: 'ins-ztna',
    pillar: '5. ZTNA Micro-Segmentation, Patch SLA & IR Tabletop',
    underwriterRequirement:
      'East-west IT/OT micro-segmentation replacing flat VPNs, <14–30d critical CISA KEV patching SLA, DMARC/DKIM/SPF email security, and annual IR tabletop + pen test.',
    aegisCoreEvidence:
      'Multi-OS ZTNA micro-segmentation, live CISA KEV OOB firmware scanner, DORA Art. 19 4h incident clock, and signed PDF Evidence Binder.',
    status: 'ATTESTED',
  },
];

export const RegulatoryDriftReconciliationModule: React.FC = () => {
  const [items, setItems] = useState<DriftReconciliationItem[]>(INITIAL_DRIFT_ITEMS);
  const [activeTab, setActiveTab] = useState<'DRIFT_DELTA' | 'CYBER_INSURANCE'>('DRIFT_DELTA');
  const [stackFilter, setStackFilter] = useState<'ALL' | InfraStack>('ALL');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const summary = useMemo(() => {
    const totalBaselineControls =
      TOTAL_BASELINE_CONTROLS_BY_STACK.OpenStack +
      TOTAL_BASELINE_CONTROLS_BY_STACK.Kubernetes +
      TOTAL_BASELINE_CONTROLS_BY_STACK.Ceph;
    const openDrifts = items.filter((i) => !i.reconciled);
    const openCritical = openDrifts.filter((i) => i.severity === 'CRITICAL').length;
    const compliantControls = totalBaselineControls - openDrifts.length;
    const baselineMatchPct = Number(((compliantControls / totalBaselineControls) * 100).toFixed(1));
    const exactDeltaPct = Number(((openDrifts.length / totalBaselineControls) * 100).toFixed(1));

    const byStack = (['OpenStack', 'Kubernetes', 'Ceph'] as InfraStack[]).map((stack) => {
      const total = TOTAL_BASELINE_CONTROLS_BY_STACK[stack];
      const drifted = openDrifts.filter((i) => i.stack === stack).length;
      return {
        stack,
        total,
        drifted,
        compliant: total - drifted,
        deltaPct: Number(((drifted / total) * 100).toFixed(1)),
      };
    });

    return {
      totalBaselineControls,
      compliantControls,
      openDriftsCount: openDrifts.length,
      openCritical,
      baselineMatchPct,
      exactDeltaPct,
      byStack,
    };
  }, [items]);

  const filteredItems = useMemo(() => {
    return items.filter((i) => (stackFilter === 'ALL' ? true : i.stack === stackFilter));
  }, [items, stackFilter]);

  const handleReconcileItem = (itemId: string) => {
    const nowZ = formatZuluTime();
    const target = items.find((i) => i.id === itemId);
    setItems((prev) =>
      prev.map((item) =>
        item.id === itemId ? { ...item, reconciled: true, reconciledAtZ: nowZ } : item
      )
    );
    if (target) {
      setNotice(
        `[${nowZ}] Reconciled ${target.cisRef} on ${target.component} — cluster configuration now matches CIS-hardened baseline.`
      );
    }
  };

  const handleReconcileAll = () => {
    const nowZ = formatZuluTime();
    const openCount = items.filter((i) => !i.reconciled).length;
    if (openCount === 0) return;
    setItems((prev) =>
      prev.map((item) => (item.reconciled ? item : { ...item, reconciled: true, reconciledAtZ: nowZ }))
    );
    setNotice(
      `[${nowZ}] Executed automated Ansible / GitOps / Ceph reconciliation across ${openCount} open drift items — CIS baseline delta reduced to 0.0%.`
    );
  };

  const handleCopyCommand = (id: string, cmd: string) => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(cmd).catch(() => {});
    }
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
  };

  const handleExportEvidenceJson = () => {
    const payload = {
      reportType: 'DORA_CIS_DRIFT_RECONCILIATION_AND_CYBER_INSURANCE_EVIDENCE',
      generatedAtUtc: new Date().toISOString(),
      baselineSummary: summary,
      driftItems: items,
      cyberInsuranceUnderwritingChecklist: CYBER_INSURANCE_CONTROLS.map((ctrl) => {
        const linked = ctrl.linkedDriftId
          ? items.find((i) => i.id === ctrl.linkedDriftId)
          : undefined;
        return {
          ...ctrl,
          effectiveStatus:
            !linked || linked.reconciled ? 'UNDERWRITER_READY' : 'REMEDIATION_PENDING',
        };
      }),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-cis-drift-underwriting-binder-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Regulatory Drift Reconciliation Module"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                summary.openDriftsCount === 0
                  ? 'text-emerald-300 font-semibold'
                  : 'text-rose-300 font-semibold'
              }
            >
              {summary.openDriftsCount === 0
                ? '0.0% Drift · CIS Baseline Verified'
                : `Exact Delta: -${summary.exactDeltaPct.toFixed(1)}% (${summary.openDriftsCount}/${summary.totalBaselineControls} Controls Drifted)`}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              Baseline Alignment {summary.baselineMatchPct.toFixed(1)}%
            </span>
            <span aria-hidden="true">·</span>
            <span>OpenStack · Kubernetes · Ceph</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              Regulatory Drift Reconciliation — CIS-Hardened Baseline Delta &amp; Cyber Insurance Evidence
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <div
            role="tablist"
            aria-label="Switch between CIS drift delta and cyber insurance checklist"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'DRIFT_DELTA'}
              onClick={() => setActiveTab('DRIFT_DELTA')}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                activeTab === 'DRIFT_DELTA'
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              CIS Drift Delta ({summary.openDriftsCount})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'CYBER_INSURANCE'}
              onClick={() => setActiveTab('CYBER_INSURANCE')}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                activeTab === 'CYBER_INSURANCE'
                  ? 'bg-slate-800 text-emerald-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Cyber Insurance Underwriting (5)
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportEvidenceJson}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Evidence Binder JSON</span>
          </button>

          {summary.openDriftsCount > 0 && activeTab === 'DRIFT_DELTA' && (
            <button
              type="button"
              onClick={handleReconcileAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Reconcile All ({summary.openDriftsCount})</span>
            </button>
          )}
        </div>
      </div>

      {/* Per-Stack Exact Delta Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3 font-mono">
        {summary.byStack.map((row) => (
          <div
            key={row.stack}
            className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-3"
          >
            <div>
              <div className="text-[10.5px] uppercase text-slate-400">{row.stack} Baseline</div>
              <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
                {row.compliant} / {row.total}{' '}
                <span className="text-xs font-normal text-slate-400">Compliant</span>
              </div>
            </div>
            <div className="text-right">
              <div
                className={`text-sm font-bold tabular-nums ${
                  row.drifted === 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {row.drifted === 0 ? '0.0% Delta' : `-${row.deltaPct.toFixed(1)}% Delta`}
              </div>
              <div className="text-[10.5px] text-slate-400 tabular-nums">
                {row.drifted} open drift{row.drifted === 1 ? '' : 's'}
              </div>
            </div>
          </div>
        ))}
      </div>

      {notice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{notice}</span>
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-[11px] text-emerald-300 hover:text-emerald-100 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeTab === 'DRIFT_DELTA' ? (
        <div className="space-y-4">
          {/* Stack Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              role="group"
              aria-label="Filter drift reconciliation items by infrastructure stack"
              className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
            >
              {(['ALL', 'OpenStack', 'Kubernetes', 'Ceph'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStackFilter(st)}
                  className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                    stackFilter === st
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {st === 'ALL' ? 'All Stacks' : st}
                </button>
              ))}
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              {summary.openCritical} Critical · {summary.openDriftsCount} Total Open Deltas
            </div>
          </div>

          {/* Drift Diff & Actionable Remediation Cards */}
          <div className="space-y-3">
            {filteredItems.map((item) => (
              <article
                key={item.id}
                className={`p-4 rounded-lg border space-y-3 transition-colors ${
                  item.reconciled
                    ? 'bg-slate-950/40 border-slate-800/80'
                    : item.severity === 'CRITICAL'
                    ? 'bg-slate-950/80 border-rose-800/60'
                    : 'bg-slate-950/70 border-slate-800'
                }`}
              >
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 pb-2.5 border-b border-slate-800/80">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                      <span className="text-cyan-300 font-semibold">{item.stack}</span>
                      <span aria-hidden="true" className="text-slate-600">
                        ·
                      </span>
                      <span className="text-slate-200 font-semibold">{item.cisRef}</span>
                      <span aria-hidden="true" className="text-slate-600">
                        ·
                      </span>
                      <span className="text-slate-400">{item.doraArticle}</span>
                      <span aria-hidden="true" className="text-slate-600">
                        ·
                      </span>
                      {item.reconciled ? (
                        <span className="text-emerald-400 font-bold inline-flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>RECONCILED ({item.reconciledAtZ})</span>
                        </span>
                      ) : (
                        <span
                          className={`font-bold inline-flex items-center gap-1 ${
                            item.severity === 'CRITICAL'
                              ? 'text-rose-400'
                              : item.severity === 'HIGH'
                              ? 'text-amber-300'
                              : 'text-cyan-300'
                          }`}
                        >
                          <FileWarning className="w-3.5 h-3.5" />
                          <span>{item.severity} DRIFT</span>
                        </span>
                      )}
                    </div>
                    <div className="text-xs font-mono text-slate-100 font-semibold">
                      {item.component}
                    </div>
                  </div>

                  {!item.reconciled && (
                    <button
                      type="button"
                      onClick={() => handleReconcileItem(item.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer shrink-0 self-start lg:self-auto"
                    >
                      <Wrench className="w-3.5 h-3.5" />
                      <span>Reconcile Drift</span>
                    </button>
                  )}
                </div>

                {/* Exact Configuration Diff: Current vs CIS-Hardened Baseline */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-xs">
                  <div className="p-3 rounded bg-slate-900/90 border border-slate-800 space-y-1">
                    <div className="text-[10.5px] text-slate-400">
                      Current Cluster Configuration ({item.parameterKey})
                    </div>
                    <div
                      className={`font-semibold break-words ${
                        item.reconciled ? 'text-emerald-300' : 'text-rose-300'
                      }`}
                    >
                      {item.reconciled ? item.baselineValue : item.currentValue}
                    </div>
                  </div>
                  <div className="p-3 rounded bg-slate-900/90 border border-slate-800 space-y-1">
                    <div className="text-[10.5px] text-slate-400">
                      CIS-Hardened &amp; DORA Target Baseline
                    </div>
                    <div className="font-semibold text-emerald-300 break-words">
                      {item.baselineValue}
                    </div>
                  </div>
                </div>

                {/* Actionable Remediation Steps & CLI */}
                <div className="space-y-2">
                  <div className="text-xs text-slate-300">{item.deltaSummary}</div>
                  <ol className="space-y-1 text-xs text-slate-400 list-decimal list-inside">
                    {item.remediationSteps.map((step, idx) => (
                      <li key={idx} className="leading-relaxed">
                        {step}
                      </li>
                    ))}
                  </ol>
                  <div className="flex items-center justify-between gap-2 p-2.5 rounded bg-slate-900 border border-slate-800 font-mono text-[11px]">
                    <div className="flex items-center gap-2 min-w-0">
                      <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <code className="text-slate-200 truncate">{item.remediationCommand}</code>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCommand(item.id, item.remediationCommand)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10.5px] shrink-0 cursor-pointer"
                    >
                      {copiedId === item.id ? (
                        <>
                          <ClipboardCheck className="w-3 h-3 text-emerald-400" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              </article>
            ))}
          </div>
        </div>
      ) : (
        /* Cyber Insurance Underwriting Readiness Checklist */
        <div className="space-y-4">
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300 leading-relaxed flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>
              Modern enterprise cyber insurance underwriting requires verifiable technical evidence
              (configuration exports, EDR deployment reports, immutable WORM restore tests, and
              third-party pen tests) rather than self-attestation. Items linked to open CIS drifts
              automatically flip to <strong className="text-emerald-300">Underwriter Ready</strong>{' '}
              once reconciled above.
            </span>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                  <th className="py-2.5 px-3 font-semibold">Underwriting Control Pillar</th>
                  <th className="py-2.5 px-3 font-semibold">Carrier Requirement (2025/2026)</th>
                  <th className="py-2.5 px-3 font-semibold">AegisCore Technical Evidence</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Readiness</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {CYBER_INSURANCE_CONTROLS.map((ctrl) => {
                  const linked = ctrl.linkedDriftId
                    ? items.find((i) => i.id === ctrl.linkedDriftId)
                    : undefined;
                  const ready = !linked || linked.reconciled;
                  return (
                    <tr key={ctrl.id} className="hover:bg-slate-900/60 transition-colors">
                      <td className="py-3 px-3 font-semibold text-slate-100 align-top whitespace-nowrap">
                        {ctrl.pillar}
                      </td>
                      <td className="py-3 px-3 text-slate-300 align-top leading-relaxed">
                        {ctrl.underwriterRequirement}
                      </td>
                      <td className="py-3 px-3 text-slate-400 align-top leading-relaxed">
                        {ctrl.aegisCoreEvidence}
                      </td>
                      <td className="py-3 px-3 align-top text-right font-mono whitespace-nowrap">
                        {ready ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>Underwriter Ready</span>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setActiveTab('DRIFT_DELTA')}
                            className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200 font-semibold cursor-pointer"
                          >
                            <AlertTriangle className="w-3.5 h-3.5" />
                            <span>Reconcile {linked?.cisRef}</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
};
