import React, { useMemo, useState } from 'react';
import {
  Server,
  ShieldCheck,
  Lock,
  KeyRound,
  Network,
  Cpu,
  Terminal,
  Copy,
  Check,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';

interface PrivateCloudDomainComparison {
  id: string;
  domain: string;
  openstackStack: string;
  openstackControls: string;
  vmwareStack: string;
  vmwareControls: string;
}

interface HardeningControlItem {
  id: string;
  platform: 'OPENSTACK' | 'VMWARE_VCF';
  title: string;
  component: string;
  standardRef: string;
  impactSummary: string;
  enforced: boolean;
  cliSnippet: string;
}

const DOMAIN_COMPARISON_MATRIX: PrivateCloudDomainComparison[] = [
  {
    id: 'iam-rbac',
    domain: 'Identity, Auth & RBAC',
    openstackStack: 'Keystone (Fernet Tokens, OIDC/SAML, TOTP MFA)',
    openstackControls:
      'Project-scoped RBAC, short-lived Fernet tokens (<15m), token revocation lists, mandatory MFA for cloud admins.',
    vmwareStack: 'vCenter SSO / VCF SDDC Manager (AD / OIDC)',
    vmwareControls:
      'Granular object-level RBAC across ESXi & NSX, ESXi Strict Lockdown Mode, isolated SDDC management VLAN.',
  },
  {
    id: 'kms-secrets',
    domain: 'Secret Management & KMS',
    openstackStack: 'Barbican + PKCS#11 HSM / HashiCorp Vault',
    openstackControls:
      'Hardware-backed Cinder LUKS volume encryption, Glance image signature verification, TLS 1.3 API termination.',
    vmwareStack: 'vSphere Native Key Provider (NKP) & External KMIP KMS',
    vmwareControls:
      'Open-Source KMS (OpenBao / Vault + SoftHSMv2) / Vault KMIP integration, vSAN Data-at-Rest encryption, encrypted vMotion & vTPM sealing.',
  },
  {
    id: 'sdn-microseg',
    domain: 'SDN Overlay & Micro-Segmentation',
    openstackStack: 'Neutron + OVN (GENEVE / VXLAN + Stateful ACLs)',
    openstackControls:
      'Distributed OVN logical firewalls on every virtual port, port-security MAC/IP anti-spoofing, default-deny Security Groups.',
    vmwareStack: 'VMware NSX-T / vDefend Distributed Firewall (DFW)',
    vmwareControls:
      'Kernel-embedded vNIC stateful L4/L7 inspection independent of guest OS, Dynamic Security Tags, East-West IDS/IPS & ATP sandbox.',
  },
  {
    id: 'compute-trust',
    domain: 'Hypervisor & Hardware Root of Trust',
    openstackStack: 'Nova + KVM / Libvirt (sVirt SELinux, vTPM 2.0, SEV-SNP)',
    openstackControls:
      'sVirt mandatory sandboxing per VM, host TPM 2.0 measured boot attestation, AMD SEV-SNP / Intel TDX confidential compute.',
    vmwareStack: 'ESXi UEFI Secure Boot + TPM 2.0 + vTPM / VBS',
    vmwareControls:
      'Stateless hardened ESXi images, disabled ESXi Shell/SSH, hardware TPM attestation before KMS key release, VBS/Credential Guard.',
  },
  {
    id: 'plane-isolation',
    domain: 'Management, Storage & Tenant Isolation',
    openstackStack: 'Dedicated VLAN/VRF for Ceph Storage, API Mgmt & OVN Overlay',
    openstackControls:
      'Zero routing between Ceph cluster network and tenant VXLAN/GENEVE fabrics; rate-limited API gateways.',
    vmwareStack: 'Isolated VMkernel Networks (vMotion, vSAN, Mgmt, TEP)',
    vmwareControls:
      'NSX DFW explicit anti-lockout infrastructure rules + dedicated VRF separation for ESXi/vCenter control plane.',
  },
];

const INITIAL_HARDENING_CONTROLS: HardeningControlItem[] = [
  {
    id: 'os-keystone-fernet',
    platform: 'OPENSTACK',
    title: 'Keystone Fernet Tokens & Mandatory Admin MFA',
    component: 'OpenStack Keystone',
    standardRef: 'CIS OpenStack 1.1 · ANSSI SecNumCloud',
    impactSummary: 'Eliminates persistent database tokens and stops compromised credential replay.',
    enforced: true,
    cliSnippet: `openstack user set --enable-multi-factor-auth --multi-factor-auth-rules password,totp admin-soc\nkeystone-manage fernet_rotate --keystone-user keystone --keystone-group keystone`,
  },
  {
    id: 'os-barbican-hsm',
    platform: 'OPENSTACK',
    title: 'Barbican HSM-Backed Cinder Encryption & Glance Signing',
    component: 'Barbican · Cinder · Glance',
    standardRef: 'NIST SP 800-53 SC-28 · DORA Art. 9',
    impactSummary: 'Guarantees block volumes are LUKS-encrypted with HSM keys and prevents unsigned VM image boot.',
    enforced: true,
    cliSnippet: `openstack volume type create --encryption-provider luks --encryption-cipher aes-xts-plain64 --encryption-key-size 256 sovereign-luks\nopenstack image set --property img_signature_verified=true rhel9-hardened`,
  },
  {
    id: 'os-neutron-ovn',
    platform: 'OPENSTACK',
    title: 'Neutron OVN GENEVE Default-Deny Micro-Segmentation',
    component: 'Neutron + OVN',
    standardRef: 'NIST SP 800-207 · Zero Trust East-West',
    impactSummary: 'Blocks lateral movement across VMs on the same KVM hypervisor using OVN distributed ACLs.',
    enforced: true,
    cliSnippet: `openstack security group create ztna-db-enclave --description "Default-deny DB tier"\nopenstack security group rule create --ingress --protocol tcp --dst-port 5432 --remote-group ztna-app-tier ztna-db-enclave`,
  },
  {
    id: 'os-nova-svirt-vtpm',
    platform: 'OPENSTACK',
    title: 'KVM sVirt SELinux Confinement & vTPM 2.0 + SEV-SNP',
    component: 'Nova · Libvirt / KVM',
    standardRef: 'ANSSI Linux KVM Guide · Confidential Compute',
    impactSummary: 'Isolates QEMU processes from host kernel escapes and encrypts guest RAM via AMD SEV-SNP.',
    enforced: false,
    cliSnippet: `openstack flavor set sovereign.confidential --property hw:tpm_model=tpm-tis --property hw:tpm_version=2.0 --property hw:mem_encryption=true`,
  },
  {
    id: 'vmw-nsx-dfw',
    platform: 'VMWARE_VCF',
    title: 'NSX-T / vDefend Distributed Firewall Default-Deny & Tags',
    component: 'VMware NSX-T / vDefend',
    standardRef: 'VMware VCF Security Guide · NIS2 Art. 21',
    impactSummary: 'Enforces kernel-level vNIC micro-segmentation keyed to dynamic security tags with East-West IDS/IPS.',
    enforced: true,
    cliSnippet: `PATCH /policy/api/v1/infra/domains/default/security-policies/ztna-east-west\n{"rules":[{"display_name":"Allow-App-To-DB","source_groups":["/infra/domains/default/groups/tag-app"],"destination_groups":["/infra/domains/default/groups/tag-db"],"services":["/infra/services/PostgreSQL"],"action":"ALLOW"},{"display_name":"Default-Drop-All","action":"DROP","logged":true}]}`,
  },
  {
    id: 'vmw-esxi-lockdown',
    platform: 'VMWARE_VCF',
    title: 'ESXi UEFI Secure Boot, TPM 2.0 Attestation & Lockdown Mode',
    component: 'VMware vSphere / ESXi',
    standardRef: 'DISA STIG ESXi 8 · CIS VMware',
    impactSummary: 'Prevents unauthorized VIB kernel modules, disables SSH/Shell, and verifies host boot before key release.',
    enforced: true,
    cliSnippet: `Get-VMHost | ForEach-Object { $_ | Get-VMHostService | Where-Object {$_.Key -in "TSM","TSM-SSH"} | Stop-VMHostService -Confirm:$false }\n(Get-View (Get-VMHost).ExtensionData.ConfigManager.HostAccessManager).ChangeLockdownMode("lockdownStrict")`,
  },
  {
    id: 'vmw-kmip-vtpm',
    platform: 'VMWARE_VCF',
    title: 'External KMIP KMS Encryption, Encrypted vMotion & vTPM 2.0',
    component: 'vCenter · KMIP KMS · vSAN',
    standardRef: 'DORA ICT Crypto · FIPS 140-3',
    impactSummary: 'Protects VM disks, live vMotion memory streams, and Windows VBS/Credential Guard secrets via external HSM.',
    enforced: true,
    cliSnippet: `Get-VM -Tag "Sovereign-Tier1" | Set-VM -KmsCluster "OpenBao-SoftHSMv2-EU" -EncryptedVMotion Required\nNew-KeyProvider -Name "AegisCore-KMIP-HSM" -Server "kmip.vault.internal" -Port 5696`,
  },
  {
    id: 'vmw-nsx-atp-ids',
    platform: 'VMWARE_VCF',
    title: 'NSX vDefend East-West IDS/IPS & Anti-Lockout Ordering',
    component: 'VMware vDefend ATP',
    standardRef: 'MITRE ATT&CK Lateral Movement Defense',
    impactSummary: 'Inspects East-West SMB/WinRM/LDAP flows inline at the vNIC while safeguarding vCenter & NSX Manager reachability.',
    enforced: false,
    cliSnippet: `PUT /policy/api/v1/infra/settings/firewall/security/intrusion-services/cluster-configs/prod-cluster-01\n{"ids_enabled": true, "mode": "DETECT_PREVENT", "preserve_mgmt_anti_lockout": true}`,
  },
];

export const OnPremCloudSecurityConsole: React.FC = () => {
  const [platformTab, setPlatformTab] = useState<'COMPARE' | 'OPENSTACK' | 'VMWARE_VCF'>('COMPARE');
  const [controls, setControls] = useState<HardeningControlItem[]>(INITIAL_HARDENING_CONTROLS);
  const [selectedControlId, setSelectedControlId] = useState<string>(INITIAL_HARDENING_CONTROLS[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const toggleControl = (id: string) => {
    setControls((prev) => prev.map((c) => (c.id === id ? { ...c, enforced: !c.enforced } : c)));
  };

  const enforceAllControls = () => {
    setControls((prev) => prev.map((c) => ({ ...c, enforced: true })));
  };

  const readinessMetrics = useMemo(() => {
    const osList = controls.filter((c) => c.platform === 'OPENSTACK');
    const vmwList = controls.filter((c) => c.platform === 'VMWARE_VCF');
    const osScore = Math.round((osList.filter((c) => c.enforced).length / osList.length) * 100);
    const vmwScore = Math.round((vmwList.filter((c) => c.enforced).length / vmwList.length) * 100);
    return {
      osScore,
      osDone: osList.filter((c) => c.enforced).length,
      osTotal: osList.length,
      vmwScore,
      vmwDone: vmwList.filter((c) => c.enforced).length,
      vmwTotal: vmwList.length,
    };
  }, [controls]);

  const visibleControls = useMemo(() => {
    if (platformTab === 'COMPARE') return controls;
    return controls.filter((c) => c.platform === platformTab);
  }, [controls, platformTab]);

  const selectedControl = useMemo(
    () =>
      visibleControls.find((c) => c.id === selectedControlId) ||
      visibleControls[0] ||
      controls[0],
    [visibleControls, selectedControlId, controls]
  );

  const handleCopySnippet = (ctrl: HardeningControlItem) => {
    void navigator.clipboard?.writeText(ctrl.cliSnippet);
    setCopiedId(ctrl.id);
    window.setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Server className="w-4 h-4 shrink-0" />
            <span>On-Premises Private Cloud Security · OpenStack vs. VMware Cloud Foundation (VCF / NSX-T)</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            OpenStack &amp; VMware vSphere / NSX-T Hardening Workbench
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Architectural comparison and interactive CIS/ANSSI hardening controls for sovereign on-premises private clouds covering IAM (Keystone vs. vCenter SSO), KMS (Barbican vs. KMIP NKP), East-West SDN micro-segmentation (Neutron OVN vs. NSX-T DFW), and hardware-rooted hypervisor trust (sVirt/vTPM/SEV-SNP vs. ESXi Secure Boot/VBS).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <div className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-xs tabular-nums flex items-center gap-4">
            <div>
              <span className="text-slate-500 block text-[10px]">OpenStack</span>
              <span className="text-emerald-400 font-bold">
                {readinessMetrics.osScore}% ({readinessMetrics.osDone}/{readinessMetrics.osTotal})
              </span>
            </div>
            <div className="h-6 w-px bg-slate-800" />
            <div>
              <span className="text-slate-500 block text-[10px]">VMware VCF</span>
              <span className="text-cyan-400 font-bold">
                {readinessMetrics.vmwScore}% ({readinessMetrics.vmwDone}/{readinessMetrics.vmwTotal})
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={enforceAllControls}
            className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs whitespace-nowrap transition-colors cursor-pointer"
          >
            Enforce Full Baseline
          </button>
        </div>
      </div>

      {/* Mode Tabs */}
      <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
        {(
          [
            { id: 'COMPARE', label: 'Side-by-Side Architecture Matrix' },
            { id: 'OPENSTACK', label: 'OpenStack (Keystone · Barbican · OVN · KVM)' },
            { id: 'VMWARE_VCF', label: 'VMware VCF (vSphere · NSX-T DFW · KMIP)' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setPlatformTab(tab.id)}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              platformTab === tab.id
                ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Architecture Comparison Table */}
      {platformTab === 'COMPARE' && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[11px] text-slate-400">
                  <th className="py-3 px-4 font-semibold w-48">Security Domain</th>
                  <th className="py-3 px-4 font-semibold">OpenStack (Open-Source Private Cloud)</th>
                  <th className="py-3 px-4 font-semibold">VMware VCF / vSphere / NSX-T (Enterprise)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {DOMAIN_COMPARISON_MATRIX.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-3 px-4 font-semibold text-slate-100 align-top">
                      {row.domain}
                    </td>
                    <td className="py-3 px-4 align-top space-y-1">
                      <div className="font-mono text-[11px] text-emerald-400 font-semibold">
                        {row.openstackStack}
                      </div>
                      <p className="text-slate-400 leading-relaxed">{row.openstackControls}</p>
                    </td>
                    <td className="py-3 px-4 align-top space-y-1">
                      <div className="font-mono text-[11px] text-cyan-400 font-semibold">
                        {row.vmwareStack}
                      </div>
                      <p className="text-slate-400 leading-relaxed">{row.vmwareControls}</p>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Interactive Hardening Controls & CLI Policy Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 space-y-2.5">
          <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Interactive Private Cloud Hardening Controls</span>
          </div>

          <div className="space-y-2">
            {visibleControls.map((ctrl) => {
              const isSelected = selectedControl.id === ctrl.id;
              return (
                <div
                  key={ctrl.id}
                  onClick={() => setSelectedControlId(ctrl.id)}
                  className={`bg-slate-950 border rounded-xl p-3.5 cursor-pointer transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                    isSelected
                      ? 'border-cyan-500/70 bg-cyan-950/20'
                      : 'border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-[10.5px] font-mono">
                      <span
                        className={
                          ctrl.platform === 'OPENSTACK'
                            ? 'text-emerald-400 font-semibold'
                            : 'text-cyan-400 font-semibold'
                        }
                      >
                        {ctrl.platform === 'OPENSTACK' ? 'OpenStack' : 'VMware VCF'}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-400">{ctrl.component}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-500">{ctrl.standardRef}</span>
                    </div>
                    <div className="text-xs font-bold text-slate-100">{ctrl.title}</div>
                    <p className="text-[11px] text-slate-400 leading-snug">{ctrl.impactSummary}</p>
                  </div>

                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleControl(ctrl.id);
                    }}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-mono font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      ctrl.enforced
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-700'
                        : 'bg-amber-950 text-amber-300 border border-amber-700'
                    }`}
                  >
                    {ctrl.enforced ? (
                      <span className="inline-flex items-center gap-1">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        ENFORCED
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        AUDIT ONLY
                      </span>
                    )}
                  </button>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Hardening Automation CLI / Policy API Snippet */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <span>Hardening Automation CLI / API</span>
              </div>
              <button
                type="button"
                onClick={() => handleCopySnippet(selectedControl)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === selectedControl.id ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5 text-cyan-400" />
                )}
                <span>{copiedId === selectedControl.id ? 'Copied' : 'Copy'}</span>
              </button>
            </div>

            <div className="space-y-1">
              <div className="text-xs font-semibold text-slate-100">{selectedControl.title}</div>
              <div className="text-[11px] font-mono text-slate-400">
                {selectedControl.component} · {selectedControl.standardRef}
              </div>
            </div>

            <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3.5 font-mono text-[11px] text-cyan-200 overflow-x-auto leading-relaxed whitespace-pre-wrap break-all">
              {selectedControl.cliSnippet}
            </pre>
          </div>

          <div className="grid grid-cols-3 gap-2 pt-3 border-t border-slate-800 text-[10.5px] font-mono text-slate-400">
            <div className="flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-purple-400 shrink-0" />
              <span>HSM / KMIP</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>OVN / NSX DFW</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>vTPM / SEV-SNP</span>
            </div>
          </div>
        </div>
      </div>

      {/* Zero-Trust On-Prem Advisory Footer */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg px-4 py-3 text-xs text-slate-400 flex items-start gap-2.5">
        <Lock className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          <strong className="text-slate-200">Hybrid Sovereign Integration:</strong> Both OpenStack Neutron OVN (GENEVE) and VMware NSX-T (GENEVE) peer natively via MP-BGP EVPN to physical Top-of-Rack Leaf switches, enabling seamless encrypted micro-segmentation across bare-metal Dark Fiber DCI links and sovereign public clouds.
        </p>
      </div>
    </section>
  );
};
