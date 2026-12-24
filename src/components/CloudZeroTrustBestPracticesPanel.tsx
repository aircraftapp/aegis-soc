import React, { useMemo, useState } from 'react';
import {
  ShieldCheck,
  Lock,
  Network,
  Cloud,
  KeyRound,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Sparkles,
  Terminal,
} from 'lucide-react';

type ZeroTrustDomain = 'ALL' | 'CLOUD_SECURITY' | 'CLOUD_NETWORK_SECURITY';

interface CloudZeroTrustControl {
  id: string;
  domain: 'CLOUD_SECURITY' | 'CLOUD_NETWORK_SECURITY';
  title: string;
  frameworkRef: string;
  principle: string;
  implementationDetail: string;
  enforcementSnippet: string;
  status: 'ENFORCED' | 'AUDIT_MODE';
}

const INITIAL_ZERO_TRUST_CONTROLS: CloudZeroTrustControl[] = [
  {
    id: 'zt-cloud-id',
    domain: 'CLOUD_SECURITY',
    title: 'Hardware-Bound Identity & Short-Lived SPIFFE / OIDC Workload SVIDs',
    frameworkRef: 'NIST SP 800-207 §2.1 · CSA ZT-IAM',
    principle: 'Zero standing credentials or static IAM access keys',
    implementationDetail:
      'All human admins authenticate via FIDO2 WebAuthn + continuous device posture; cloud workloads receive 15-minute SPIFFE X.509 SVIDs rotated automatically via sovereign SPIRE servers.',
    enforcementSnippet:
      'spire-server entry create -spiffeID spiffe://aegiscore.eu/ns/prod/sa/api -ttl 900',
    status: 'ENFORCED',
  },
  {
    id: 'zt-cloud-cspm',
    domain: 'CLOUD_SECURITY',
    title: 'Confidential Compute Attestation & Sovereign HYOK KMS',
    frameworkRef: 'SecNumCloud v3.2 §19.6 · NIS2 Art. 21',
    principle: 'Verify workload integrity before releasing decryption keys',
    implementationDetail:
      'AMD SEV-SNP / TPM 2.0 quotes are verified before Open-Source HSM (Nitrokey NetHSM / CrypTech) releases envelope encryption keys; immutable object lock protects cloud audit logs against ransomware tampering.',
    enforcementSnippet:
      'osc-cli kms verify-attestation --pcr0-policy strict --hsm-quorum eu-fr-pa4',
    status: 'ENFORCED',
  },
  {
    id: 'zt-cloud-jit',
    domain: 'CLOUD_SECURITY',
    title: 'Just-in-Time (JIT) Ephemeral Break-Glass Elevation',
    frameworkRef: 'NIST SP 800-207 · ISO 27001 A.8.2',
    principle: 'Eliminate permanent privileged cloud console roles',
    implementationDetail:
      'Cloud K8s cluster-admin and IaaS IAM mutations require dual-approval JIT tickets that mint time-boxed (15–30 min) short-lived SSH/mTLS certificates bound to source posture.',
    enforcementSnippet:
      'aegis-pam mint-cert --role cloud-k8s-admin --ttl 15m --require-fido2 --ticket SOC-JIT',
    status: 'AUDIT_MODE',
  },
  {
    id: 'zt-net-sdp',
    domain: 'CLOUD_NETWORK_SECURITY',
    title: 'Dark-Cloud ZTNA / Software-Defined Perimeter (Zero Public Ingress)',
    frameworkRef: 'CSA SDP v2.0 · NIST SP 800-207 §3.2',
    principle: 'Make cloud infrastructure invisible to port scanners',
    implementationDetail:
      'Replaces legacy IPSec/SSL VPNs with outbound-only Identity-Aware ZTNA Connectors; zero public IPs expose SSH (22), RDP (3389), or Kubernetes API (6443) to the internet.',
    enforcementSnippet:
      'pf.conf: block drop in quick on egress proto tcp to port { 22, 3389, 6443 }',
    status: 'ENFORCED',
  },
  {
    id: 'zt-net-ebpf',
    domain: 'CLOUD_NETWORK_SECURITY',
    title: 'East-West eBPF / Cilium L7 Micro-Segmentation & Mandatory mTLS PQC',
    frameworkRef: 'NIST SP 800-207A · DORA Art. 9',
    principle: 'Assume breach inside every VPC and Kubernetes namespace',
    implementationDetail:
      'Every pod-to-pod and VM-to-VM socket is authenticated with mutual TLS 1.3 + ML-KEM-768 PQC and governed by identity-based eBPF Cilium L7 policies instead of broad CIDR allowlists.',
    enforcementSnippet:
      'cilium policy enforce --l7-mtls-pqc ml-kem-768 --default-deny-east-west',
    status: 'ENFORCED',
  },
  {
    id: 'zt-net-egress',
    domain: 'CLOUD_NETWORK_SECURITY',
    title: 'Default-Deny Cloud Egress Filtering & TLS/DNS Inspection',
    frameworkRef: 'CISA Zero Trust Maturity Model v2.0',
    principle: 'Stop C2 beaconing and unauthorized data exfiltration',
    implementationDetail:
      'Workloads cannot initiate arbitrary outbound internet connections; egress passes through FQDN-allowlisted cloud NAT proxies inspecting SNI/DNS queries for DGA and covert tunneling.',
    enforcementSnippet:
      'nft add rule inet egress_guard output oifname "wan0" ct state new drop',
    status: 'AUDIT_MODE',
  },
  {
    id: 'zt-net-overlay',
    domain: 'CLOUD_NETWORK_SECURITY',
    title: 'Encrypted VXLAN/GENEVE Multi-Tenant Isolation & BGP EVPN Filtering',
    frameworkRef: 'RFC 7432 / 8926 · SecNumCloud Network Isolation',
    principle: 'Cryptographic tenant separation across hybrid cloud & DCI links',
    implementationDetail:
      'Encapsulates tenant VNIs inside IPsec/WireGuard + DWDM optical separation between data centers while dropping UDP 4789/6081 on tenant-facing ports to prevent VNI spoofing.',
    enforcementSnippet:
      'vtep-guard: block udp dport { 4789, 6081 } on tenant-access-ifaces; enable evpn-rpki',
    status: 'ENFORCED',
  },
];

export const CloudZeroTrustBestPracticesPanel: React.FC = () => {
  const [controls, setControls] = useState<CloudZeroTrustControl[]>(INITIAL_ZERO_TRUST_CONTROLS);
  const [domainFilter, setDomainFilter] = useState<ZeroTrustDomain>('ALL');
  const [selectedControlId, setSelectedControlId] = useState<string>(
    INITIAL_ZERO_TRUST_CONTROLS[3].id
  );

  const visibleControls = useMemo(() => {
    if (domainFilter === 'ALL') return controls;
    return controls.filter((c) => c.domain === domainFilter);
  }, [controls, domainFilter]);

  const activeControl = useMemo(
    () => controls.find((c) => c.id === selectedControlId) || visibleControls[0] || controls[0],
    [controls, visibleControls, selectedControlId]
  );

  const stats = useMemo(() => {
    const total = controls.length;
    const enforced = controls.filter((c) => c.status === 'ENFORCED').length;
    const cloudSecEnforced = controls.filter(
      (c) => c.domain === 'CLOUD_SECURITY' && c.status === 'ENFORCED'
    ).length;
    const cloudSecTotal = controls.filter((c) => c.domain === 'CLOUD_SECURITY').length;
    const netSecEnforced = controls.filter(
      (c) => c.domain === 'CLOUD_NETWORK_SECURITY' && c.status === 'ENFORCED'
    ).length;
    const netSecTotal = controls.filter((c) => c.domain === 'CLOUD_NETWORK_SECURITY').length;

    return {
      total,
      enforced,
      pct: Math.round((enforced / Math.max(1, total)) * 100),
      cloudSecEnforced,
      cloudSecTotal,
      netSecEnforced,
      netSecTotal,
    };
  }, [controls]);

  const handleToggleControl = (id: string) => {
    setControls((prev) =>
      prev.map((c) =>
        c.id === id ? { ...c, status: c.status === 'ENFORCED' ? 'AUDIT_MODE' : 'ENFORCED' } : c
      )
    );
  };

  const handleEnforceAll = () => {
    setControls((prev) => prev.map((c) => ({ ...c, status: 'ENFORCED' })));
  };

  return (
    <section
      aria-label="ZTNA and Cloud Zero Trust Security Best Practices"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
            <ShieldCheck className="w-4 h-4" />
            <span>NIST SP 800-207 · CSA SDP v2.0 · CISA Zero Trust v2.0</span>
          </div>
          <h2 className="text-lg font-semibold text-white mt-1">
            ZTNA &amp; Zero Trust Best Practices — Cloud Security &amp; Cloud Network Security
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Enforce never-trust, always-verify architecture separately across Cloud Workload/IAM
            Security and Cloud Network Micro-Segmentation planes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="Filter Zero Trust domain"
            className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs"
          >
            {(
              [
                { id: 'ALL', label: 'All Pillars' },
                { id: 'CLOUD_SECURITY', label: 'Cloud Security' },
                { id: 'CLOUD_NETWORK_SECURITY', label: 'Cloud Network (ZTNA)' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setDomainFilter(opt.id)}
                className={`px-2.5 py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                  domainFilter === opt.id
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {stats.enforced < stats.total && (
            <button
              type="button"
              onClick={handleEnforceAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Enforce Full Baseline</span>
            </button>
          )}
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Zero Trust Cloud Maturity
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
              {stats.pct}%
            </span>
            <span className="text-xs font-mono text-slate-400 tabular-nums">
              {stats.enforced}/{stats.total} Enforced
            </span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Cloud className="w-3.5 h-3.5 text-cyan-400" />
            <span>Cloud Security Plane (IAM / KMS / JIT)</span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-cyan-400">
              {stats.cloudSecEnforced}/{stats.cloudSecTotal}
            </span>
            <span className="text-[11px] font-mono text-slate-400">Identity &amp; Data</span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Network className="w-3.5 h-3.5 text-purple-400" />
            <span>Cloud Network Security (ZTNA / eBPF)</span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-purple-400">
              {stats.netSecEnforced}/{stats.netSecTotal}
            </span>
            <span className="text-[11px] font-mono text-slate-400">Micro-Seg &amp; Egress</span>
          </div>
        </div>
      </div>

      {/* Main Split: Best Practice Controls List + Enforcement Blueprint Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-7 space-y-2">
          {visibleControls.map((ctrl) => {
            const isSelected = activeControl.id === ctrl.id;
            const isEnforced = ctrl.status === 'ENFORCED';
            return (
              <div
                key={ctrl.id}
                onClick={() => setSelectedControlId(ctrl.id)}
                className={`rounded-xl border p-3.5 transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-slate-950 border-cyan-500/70'
                    : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono">
                      <span
                        className={
                          ctrl.domain === 'CLOUD_SECURITY' ? 'text-cyan-400' : 'text-purple-400'
                        }
                      >
                        {ctrl.domain === 'CLOUD_SECURITY'
                          ? 'CLOUD SECURITY'
                          : 'CLOUD NETWORK SECURITY'}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="text-slate-400">{ctrl.frameworkRef}</span>
                    </div>
                    <h3 className="text-sm font-semibold text-white">{ctrl.title}</h3>
                    <p className="text-xs text-slate-400">{ctrl.principle}</p>
                  </div>

                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleToggleControl(ctrl.id);
                    }}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold shrink-0 border transition-colors cursor-pointer ${
                      isEnforced
                        ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 hover:bg-emerald-900/70'
                        : 'bg-amber-950/60 border-amber-700 text-amber-300 hover:bg-amber-900/60'
                    }`}
                  >
                    {isEnforced ? 'ENFORCED' : 'AUDIT MODE'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        {/* Right: Technical Architecture Blueprint Inspector */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="border-b border-slate-800 pb-3 space-y-1">
            <div className="flex items-center justify-between text-[10px] font-mono">
              <span className="text-cyan-400 uppercase tracking-wider flex items-center gap-1.5">
                {activeControl.domain === 'CLOUD_SECURITY' ? (
                  <KeyRound className="w-3.5 h-3.5" />
                ) : (
                  <Layers className="w-3.5 h-3.5" />
                )}
                <span>Control Enforcement Blueprint</span>
              </span>
              <span
                className={
                  activeControl.status === 'ENFORCED'
                    ? 'text-emerald-400 font-bold'
                    : 'text-amber-400 font-bold'
                }
              >
                {activeControl.status}
              </span>
            </div>
            <h3 className="text-sm font-semibold text-white">{activeControl.title}</h3>
            <div className="text-[11px] font-mono text-slate-400">{activeControl.frameworkRef}</div>
          </div>

          <div className="space-y-2 text-xs">
            <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Architectural Best-Practice Implementation
            </div>
            <p className="text-slate-200 leading-relaxed">{activeControl.implementationDetail}</p>
          </div>

          <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-emerald-400">
              <Terminal className="w-3.5 h-3.5" />
              <span>Policy Enforcement Command</span>
            </div>
            <code className="block text-[11px] font-mono text-cyan-200 break-all leading-relaxed">
              {activeControl.enforcementSnippet}
            </code>
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            <div className="flex items-center gap-1.5 text-xs text-slate-300">
              {activeControl.status === 'ENFORCED' ? (
                <>
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>Active across EU sovereign cloud enclaves</span>
                </>
              ) : (
                <>
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>Currently in non-blocking Audit Mode</span>
                </>
              )}
            </div>
            <button
              type="button"
              onClick={() => handleToggleControl(activeControl.id)}
              className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors shrink-0 cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>{activeControl.status === 'ENFORCED' ? 'Switch to Audit' : 'Enforce Now'}</span>
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};
