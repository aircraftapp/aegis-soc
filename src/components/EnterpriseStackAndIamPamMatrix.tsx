import React, { useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  Fingerprint,
  KeyRound,
  Layers,
  Lock,
  Radio,
  Server,
  Shield,
  ShieldCheck,
  Workflow,
} from 'lucide-react';

type StackPresetId = 'sovereign_eu' | 'cloud_zsp' | 'enterprise_hybrid' | 'oss_sovereign';

interface IamPamVendorProfile {
  id: string;
  name: string;
  vendor: string;
  category: 'PAM' | 'IAM / MFA' | 'IGA / IAM' | 'PAM / Cloud ZSP';
  origin: string;
  certification: string;
  website?: string;
  highlightTag: string;
  bestFor: string;
  tradeoff: string;
  scores: {
    sovereignty: number;
    zeroStanding: number;
    otLegacy: number;
    cloudK8s: number;
    costEfficiency: number;
  };
  presets: StackPresetId[];
}

const IAM_PAM_CATALOG: IamPamVendorProfile[] = [
  {
    id: 'wallix',
    name: 'WALLIX Bastion + Trustelem',
    vendor: 'WALLIX (France)',
    category: 'PAM',
    origin: 'EU / France',
    certification: 'ANSSI CSPN · NIS2 / DORA / OIV Ready',
    website: 'https://www.wallix.com/',
    highlightTag: 'Sovereign EU PAM Benchmark',
    bestFor:
      'OIV/OSE critical infrastructure, RDP/SSH/HTTPS session recording, OT/SCADA jump-host governance, and French/EU regulatory audits.',
    tradeoff:
      'Strongest in bastion & session recording; pair with Teleport or OpenBao for ephemeral Kubernetes/cloud API credentials.',
    scores: {
      sovereignty: 98,
      zeroStanding: 84,
      otLegacy: 96,
      cloudK8s: 78,
      costEfficiency: 82,
    },
    presets: ['sovereign_eu', 'enterprise_hybrid'],
  },
  {
    id: 'rcdevs',
    name: 'RCDevs WebADM · OpenOTP · SpanKey',
    vendor: 'RCDevs Security (Luxembourg)',
    category: 'IAM / MFA',
    origin: 'EU / Luxembourg',
    certification: 'FIDO2 · WebAuthn · eIDAS / PSD2 · On-Prem PKI',
    website: 'https://www.rcdevs.com/',
    highlightTag: 'Sovereign On-Prem MFA & SSH Keys',
    bestFor:
      'Air-gapped & sovereign on-prem MFA (FIDO2/YubiKey, Push, TOTP, SmartCard), RADIUS/SAML/OIDC IdP, and centralized Linux/BSD SSH key lifecycle via SpanKey.',
    tradeoff:
      'Dedicated IAM/MFA/PKI plane—pairs seamlessly in front of WALLIX Bastion, OpenBSD PF gateways, and Keycloak via RADIUS or SAML 2.0.',
    scores: {
      sovereignty: 97,
      zeroStanding: 86,
      otLegacy: 94,
      cloudK8s: 82,
      costEfficiency: 92,
    },
    presets: ['sovereign_eu', 'oss_sovereign', 'enterprise_hybrid'],
  },
  {
    id: 'systancia',
    name: 'Systancia Cleanroom PAM',
    vendor: 'Systancia (France)',
    category: 'PAM',
    origin: 'EU / France',
    certification: 'ANSSI Qualified (CSPN / Visa de Sécurité)',
    website: 'https://www.systancia.com/',
    highlightTag: 'Disposable Admin Cleanroom Peer',
    bestFor:
      'Ultra-high-security OIV/Defense administration where every privileged session boots a fresh, disposable isolated virtual desktop (blocks infostealer lateral movement).',
    tradeoff:
      'Requires VDI/hypervisor capacity for ephemeral cleanroom VMs; ideal alongside or as a sovereign alternative to WALLIX.',
    scores: {
      sovereignty: 99,
      zeroStanding: 91,
      otLegacy: 92,
      cloudK8s: 74,
      costEfficiency: 76,
    },
    presets: ['sovereign_eu'],
  },
  {
    id: 'teleport',
    name: 'Teleport Identity-Native PAM',
    vendor: 'Teleport (US · Apache-2.0 Core)',
    category: 'PAM / Cloud ZSP',
    origin: 'Open-Core / US',
    certification: 'SOC 2 Type II · FedRAMP · FIPS 140-3',
    website: 'https://goteleport.com/',
    highlightTag: 'Best Modern Zero-Standing PAM',
    bestFor:
      'Eliminating static passwords & SSH keys entirely using short-lived X.509/SSH certificates across Linux, Kubernetes, PostgreSQL, AWS/GCP, and Windows.',
    tradeoff:
      'US vendor jurisdiction (self-hostable on-prem); less focused on legacy industrial OT protocols than WALLIX.',
    scores: {
      sovereignty: 76,
      zeroStanding: 98,
      otLegacy: 70,
      cloudK8s: 99,
      costEfficiency: 84,
    },
    presets: ['cloud_zsp', 'enterprise_hybrid'],
  },
  {
    id: 'cyberark',
    name: 'CyberArk PAM & Conjur',
    vendor: 'CyberArk (Global Tier-1)',
    category: 'PAM',
    origin: 'Global / Israel-US',
    certification: 'ISO 27001 · SOC 2 · FedRAMP High',
    website: 'https://www.cyberark.com/',
    highlightTag: 'Fortune 500 Full-Suite Vault',
    bestFor:
      'Large multinational banks/telcos needing exhaustive credential rotation plugins, endpoint privilege elevation (EPM), and CI/CD secrets (Conjur).',
    tradeoff:
      'Highest TCO and operational complexity; non-EU jurisdiction can conflict with strict ANSSI SecNumCloud mandates.',
    scores: {
      sovereignty: 65,
      zeroStanding: 90,
      otLegacy: 91,
      cloudK8s: 88,
      costEfficiency: 58,
    },
    presets: ['enterprise_hybrid'],
  },
  {
    id: 'boundary_openbao',
    name: 'HashiCorp Boundary + OpenBao',
    vendor: 'HashiCorp / Linux Foundation OpenBao',
    category: 'PAM / Cloud ZSP',
    origin: 'Open-Source / Hybrid',
    certification: 'MPL-2.0 (OpenBao) · Dynamic JIT Secrets',
    website: 'https://openbao.org/',
    highlightTag: 'Best IaC & Ephemeral Secrets Broker',
    bestFor:
      'Terraform-driven multi-cloud networks needing automated dynamic database credentials, SSH CA signing, and zero-trust session brokering without VPNs.',
    tradeoff:
      'Requires engineering maturity to assemble full video session recording compared to turnkey WALLIX Bastion.',
    scores: {
      sovereignty: 90,
      zeroStanding: 95,
      otLegacy: 66,
      cloudK8s: 96,
      costEfficiency: 94,
    },
    presets: ['cloud_zsp', 'oss_sovereign'],
  },
  {
    id: 'keycloak_midpoint',
    name: 'Keycloak + Evolveum MidPoint',
    vendor: 'CNCF Keycloak & Evolveum (EU/Slovakia)',
    category: 'IGA / IAM',
    origin: 'EU Open-Source (Apache-2.0)',
    certification: 'CNCF Incubating · eIDAS / OIDC / SCIM 2.0',
    website: 'https://www.keycloak.org/',
    highlightTag: 'Best Sovereign OSS IAM + IGA',
    bestFor:
      'Zero-lock-in EU sovereign SSO (Keycloak) combined with full Identity Governance, Segregation of Duties (SoD), and quarterly access recertification (MidPoint).',
    tradeoff:
      'Pair with RCDevs OpenOTP for hardware FIDO2/RADIUS MFA and WALLIX/Teleport for privileged session recording.',
    scores: {
      sovereignty: 99,
      zeroStanding: 85,
      otLegacy: 78,
      cloudK8s: 94,
      costEfficiency: 98,
    },
    presets: ['sovereign_eu', 'oss_sovereign'],
  },
];

const STACK_PRESETS: Record<
  StackPresetId,
  {
    label: string;
    verdict: string;
    formula: string;
  }
> = {
  sovereign_eu: {
    label: 'Sovereign EU / ANSSI OIV Stack',
    verdict: 'Recommended for France/EU NIS2, DORA & SecNumCloud',
    formula: 'WALLIX Bastion + RCDevs OpenOTP/WebADM + Keycloak/MidPoint + CISO Assistant + Netcool',
  },
  cloud_zsp: {
    label: 'Cloud-Native Zero-Standing Stack',
    verdict: 'Recommended for Kubernetes, Multi-Cloud & DevSecOps',
    formula: 'Teleport + OpenBao/Boundary + RCDevs FIDO2 + CISO Assistant + IBM Netcool/SIEM',
  },
  enterprise_hybrid: {
    label: 'Global Enterprise Hybrid Stack',
    verdict: 'Recommended for Large Carrier / Financial IT + OT Estates',
    formula: 'WALLIX (OT/EU) or CyberArk (Global) + Teleport (K8s) + RCDevs OpenOTP + IBM Netcool',
  },
  oss_sovereign: {
    label: 'Open-Source Sovereign Stack',
    verdict: 'Lowest Licensing TCO with Full EU Data Residency',
    formula: 'Keycloak + Evolveum MidPoint + RCDevs OpenOTP/SpanKey + OpenBao + CISO Assistant',
  },
};

const NETCOOL_PROBE_SNIPPET = `# IBM Tivoli Netcool/OMNIbus — AegisCore XDR Probe Rules (mttrapd / webhook.rules)
if (match(@Agent, "AegisCore-XDR")) {
  @Manager    = "AegisCore XDR Multi-OS Command"
  @Node       = $src_host
  @AlertGroup = $platform + ":" + $mitre_tactic
  @AlertKey   = $incident_id + ":" + $src_ip
  @Severity   = ($sev == "critical") ? 5 : (($sev == "high") ? 4 : 3)
  @Summary    = "[AEGISCORE] " + $action + " " + $src_ip + " -> " + $dst_ip + " (" + $msg + ")"
  @Identifier = @Node + @AlertKey + @AlertGroup + @Type
}`;

const CISO_ASSISTANT_SNIPPET = `# CISO Assistant (Intuitem) GRC API — Auto-Sync NIS2 / DORA / EBIOS RM Evidence
POST https://ciso-assistant.internal/api/evidences/
Authorization: Token $CISO_ASSISTANT_API_TOKEN
Content-Type: application/json
{
  "name": "AegisCore-Weekly-SecNumCloud-Compliance-Ledger.pdf",
  "applied_controls": ["NIS2-ART21-ACCESS", "DORA-ART9-PAM", "ISO27001-A8.2"],
  "ebios_rm_risk_scenario": "RS-04-PRIVILEGED-CREDENTIAL-ABUSE",
  "sha256_integrity": "verified_rfc3161_chain_root"
}`;

const RCDEVS_WALLIX_SNIPPET = `# RCDevs WebADM / OpenOTP (https://www.rcdevs.com/) -> WALLIX Bastion + OpenBSD/Linux PAM
# 1. WALLIX Bastion External Auth (RADIUS / SAML 2.0 -> RCDevs OpenOTP Server)
radius_server   = openotp-ha.internal:1812  # TLS/RadSec (2083)
mfa_policy      = FIDO2_WEBAUTHN_OR_PUSH    # Hardware YubiKey / OpenOTP Token
spankey_ssh_ca  = enabled                   # Short-lived SSH keys for FreeBSD/OpenBSD/Linux
pam_session_ttl = 30m                       # Zero Standing Privileges + 4-Eyes Approval`;

export const EnterpriseStackAndIamPamMatrix: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'pam_iam' | 'rcdevs' | 'netcool_ciso'>('pam_iam');
  const [selectedPreset, setSelectedPreset] = useState<StackPresetId>('sovereign_eu');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const presetMeta = STACK_PRESETS[selectedPreset];

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
      {/* Header & Visual Navigation Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Enterprise Ecosystem Blueprint</span>
            <span aria-hidden="true">·</span>
            <span>IBM Tivoli Netcool · CISO Assistant · RCDevs OpenOTP · WALLIX &amp; PAM Matrix</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Layers className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>IAM / PAM Architecture, RCDevs, CISO Assistant &amp; IBM Tivoli Netcool Hub</span>
          </h2>
        </div>

        <div className="inline-flex p-0.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs shrink-0">
          <button
            type="button"
            onClick={() => setActiveTab('pam_iam')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'pam_iam'
                ? 'bg-cyan-500/20 text-cyan-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            PAM &amp; IAM Suggestions (7)
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('rcdevs')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'rcdevs'
                ? 'bg-emerald-500/20 text-emerald-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            RCDevs OpenOTP / WebADM
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('netcool_ciso')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'netcool_ciso'
                ? 'bg-amber-500/20 text-amber-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            IBM Netcool &amp; CISO Assistant
          </button>
        </div>
      </div>

      {/* Visual Architecture Flow Graphic (Always Visible — 1-Second Situational Scan) */}
      <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 overflow-x-auto">
        <div className="min-w-[760px] grid grid-cols-5 gap-3 items-center font-mono text-[11px]">
          <div className="p-3 rounded-lg bg-slate-900 border border-emerald-800/70 space-y-1">
            <div className="text-emerald-400 font-bold flex items-center gap-1.5">
              <Fingerprint className="w-3.5 h-3.5 shrink-0" />
              <span>1. IAM &amp; MFA</span>
            </div>
            <div className="text-slate-100 font-semibold">RCDevs WebADM / OpenOTP</div>
            <div className="text-[10px] text-slate-400">FIDO2 · RADIUS · Keycloak · MidPoint</div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900 border border-cyan-800/70 space-y-1">
            <div className="text-cyan-400 font-bold flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 shrink-0" />
              <span>2. PAM Bastion</span>
            </div>
            <div className="text-slate-100 font-semibold">WALLIX · Teleport · Systancia</div>
            <div className="text-[10px] text-slate-400">JIT Sessions · Recording · ZSP</div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900 border border-indigo-800/70 space-y-1">
            <div className="text-indigo-400 font-bold flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 shrink-0" />
              <span>3. Enforcement</span>
            </div>
            <div className="text-slate-100 font-semibold">AegisCore XDR / PF / eBPF</div>
            <div className="text-[10px] text-slate-400">Multi-OS Firewalls · EDR · PQC</div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900 border border-amber-800/70 space-y-1">
            <div className="text-amber-400 font-bold flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 shrink-0" />
              <span>4. NOC / AIOps</span>
            </div>
            <div className="text-slate-100 font-semibold">IBM Tivoli Netcool/OMNIbus</div>
            <div className="text-[10px] text-slate-400">ObjectServer · SNMP · QRadar</div>
          </div>

          <div className="p-3 rounded-lg bg-slate-900 border border-rose-800/70 space-y-1">
            <div className="text-rose-400 font-bold flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>5. GRC Governance</span>
            </div>
            <div className="text-slate-100 font-semibold">CISO Assistant (Intuitem)</div>
            <div className="text-[10px] text-slate-400">EBIOS RM · NIS2 · DORA · ISO 27001</div>
          </div>
        </div>
      </div>

      {/* TAB 1: PAM & IAM Recommendations Matrix (WALLIX + Alternatives) */}
      {activeTab === 'pam_iam' && (
        <div className="space-y-4">
          {/* Interactive Stack Preset Selector */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 rounded-xl bg-slate-950 border border-slate-800 p-4">
            <div className="space-y-1">
              <div className="text-xs font-mono text-cyan-400 font-semibold">
                {presetMeta.verdict}
              </div>
              <div className="text-xs font-mono text-slate-200">{presetMeta.formula}</div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
              {(Object.keys(STACK_PRESETS) as StackPresetId[]).map((presetId) => (
                <button
                  key={presetId}
                  type="button"
                  onClick={() => setSelectedPreset(presetId)}
                  className={`px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                    selectedPreset === presetId
                      ? 'bg-cyan-950 border-cyan-600 text-cyan-200 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {STACK_PRESETS[presetId].label}
                </button>
              ))}
            </div>
          </div>

          {/* Visual Scorecard Cards */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {IAM_PAM_CATALOG.map((item) => {
              const isInPreset = item.presets.includes(selectedPreset);
              return (
                <div
                  key={item.id}
                  className={`rounded-xl p-4 border transition-colors space-y-3 ${
                    isInPreset
                      ? 'bg-slate-950 border-cyan-700/80'
                      : 'bg-slate-950/60 border-slate-800/80 opacity-80'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
                        <span className="text-cyan-400 font-semibold">{item.category}</span>
                        <span aria-hidden="true">·</span>
                        <span>{item.origin}</span>
                        {isInPreset && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-emerald-400 font-semibold">Selected Blueprint</span>
                          </>
                        )}
                      </div>
                      <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                        <span>{item.name}</span>
                        {item.website && (
                          <a
                            href={item.website}
                            target="_blank"
                            rel="noreferrer"
                            className="text-cyan-400 hover:text-cyan-300 inline-flex items-center"
                            title={`Visit ${item.name}`}
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        )}
                      </h3>
                      <div className="text-[11px] font-mono text-slate-400">
                        {item.certification}
                      </div>
                    </div>
                    <span className="text-[11px] font-mono font-semibold text-amber-300 shrink-0">
                      {item.highlightTag}
                    </span>
                  </div>

                  {/* Graphical 5-Axis Capability Bars */}
                  <div className="grid grid-cols-5 gap-2 pt-1 font-mono text-[10px]">
                    {[
                      { label: 'EU Sov', val: item.scores.sovereignty, color: '#10b981' },
                      { label: 'Zero-SP', val: item.scores.zeroStanding, color: '#22d3ee' },
                      { label: 'OT/ICS', val: item.scores.otLegacy, color: '#f59e0b' },
                      { label: 'K8s/Cld', val: item.scores.cloudK8s, color: '#818cf8' },
                      { label: 'TCO', val: item.scores.costEfficiency, color: '#38bdf8' },
                    ].map((metric) => (
                      <div key={metric.label} className="space-y-1">
                        <div className="flex items-center justify-between text-slate-400">
                          <span>{metric.label}</span>
                          <span className="text-slate-200 tabular-nums font-bold">{metric.val}</span>
                        </div>
                        <div className="h-1.5 rounded-sm bg-slate-900 overflow-hidden">
                          <div
                            className="h-full rounded-sm"
                            style={{ width: `${metric.val}%`, backgroundColor: metric.color }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs pt-1 border-t border-slate-800/80">
                    <div>
                      <div className="text-[10px] font-mono text-emerald-400 font-semibold">
                        Best Fit
                      </div>
                      <p className="text-slate-300 leading-snug mt-0.5">{item.bestFor}</p>
                    </div>
                    <div>
                      <div className="text-[10px] font-mono text-amber-400 font-semibold">
                        Architectural Note
                      </div>
                      <p className="text-slate-400 leading-snug mt-0.5">{item.tradeoff}</p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 2: RCDevs OpenOTP / WebADM Deep Integration */}
      {activeTab === 'rcdevs' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-7 space-y-4">
            <div className="rounded-xl bg-slate-950 border border-emerald-800/70 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-[11px] font-mono text-emerald-400 font-semibold">
                    Sovereign EU IAM · MFA · PKI · SSH Key Engine (Luxembourg)
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                    RCDevs WebADM + OpenOTP Server + SpanKey
                  </h3>
                </div>
                <a
                  href="https://www.rcdevs.com/"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-200 text-xs font-mono font-semibold whitespace-nowrap transition-colors"
                >
                  <span>rcdevs.com</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono text-xs">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-400">MFA Protocols</div>
                  <div className="font-bold text-emerald-300 mt-0.5">FIDO2 · Push · TOTP</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-400">Federation</div>
                  <div className="font-bold text-cyan-300 mt-0.5">RADIUS · SAML · OIDC</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-400">SSH / Linux</div>
                  <div className="font-bold text-amber-300 mt-0.5">SpanKey + PAM</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-400">Residency</div>
                  <div className="font-bold text-slate-100 mt-0.5">100% On-Prem EU</div>
                </div>
              </div>

              <div className="text-xs text-slate-300 leading-relaxed">
                Deploying <strong className="text-slate-100">RCDevs WebADM + OpenOTP</strong> in front of{' '}
                <strong className="text-cyan-300">WALLIX Bastion</strong> (via RadSec/RADIUS or SAML 2.0) and directly on{' '}
                <strong className="text-slate-100">OpenBSD / FreeBSD / Linux</strong> hosts via{' '}
                <strong className="text-emerald-300">SpanKey</strong> gives full European sovereign phishing-resistant FIDO2/YubiKey MFA without any US cloud IdP dependency.
              </div>
            </div>
          </div>

          <div className="xl:col-span-5 rounded-xl bg-slate-950 border border-slate-800 p-4 flex flex-col justify-between space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-semibold text-cyan-300 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" />
                <span>RCDevs OpenOTP + WALLIX Bastion Bridge</span>
              </span>
              <button
                type="button"
                onClick={() => handleCopy('rcdevs', RCDEVS_WALLIX_SNIPPET)}
                className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === 'rcdevs' ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copiedKey === 'rcdevs' ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-emerald-200 overflow-x-auto leading-relaxed">
              {RCDEVS_WALLIX_SNIPPET}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 3: IBM Tivoli Netcool/OMNIbus & CISO Assistant (Intuitem) */}
      {activeTab === 'netcool_ciso' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          {/* IBM Tivoli Netcool/OMNIbus Card */}
          <div className="rounded-xl bg-slate-950 border border-amber-800/70 p-4 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[11px] font-mono text-amber-400 font-semibold">
                  Enterprise NOC / SOC Event Correlation &amp; AIOps
                </div>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5 flex items-center gap-1.5">
                  <Server className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>IBM Tivoli Netcool/OMNIbus</span>
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('netcool', NETCOOL_PROBE_SNIPPET)}
                className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 cursor-pointer shrink-0"
              >
                {copiedKey === 'netcool' ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copiedKey === 'netcool' ? 'Copied' : 'Copy Rules'}</span>
              </button>
            </div>

            <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Ingestion</div>
                <div className="font-bold text-amber-300">ObjectServer</div>
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Probes</div>
                <div className="font-bold text-cyan-300">MTTrapd · Syslog</div>
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">SIEM Pair</div>
                <div className="font-bold text-emerald-300">IBM QRadar</div>
              </div>
            </div>

            <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-amber-200 overflow-x-auto leading-relaxed">
              {NETCOOL_PROBE_SNIPPET}
            </pre>
          </div>

          {/* CISO Assistant (Intuitem GRC) Card */}
          <div className="rounded-xl bg-slate-950 border border-rose-800/70 p-4 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[11px] font-mono text-rose-400 font-semibold">
                  Open-Source &amp; Enterprise GRC · EBIOS RM · NIS2 · DORA
                </div>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5 flex items-center gap-1.5">
                  <Workflow className="w-4 h-4 text-rose-400 shrink-0" />
                  <span>CISO Assistant (by Intuitem)</span>
                </h3>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <a
                  href="https://intuitem.com/"
                  target="_blank"
                  rel="noreferrer"
                  className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-300 inline-flex items-center gap-1"
                >
                  <span>intuitem.com</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
                <button
                  type="button"
                  onClick={() => handleCopy('ciso', CISO_ASSISTANT_SNIPPET)}
                  className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKey === 'ciso' ? (
                    <Check className="w-3 h-3 text-emerald-400" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{copiedKey === 'ciso' ? 'Copied' : 'Copy API'}</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Risk Engine</div>
                <div className="font-bold text-rose-300">EBIOS RM</div>
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Frameworks</div>
                <div className="font-bold text-cyan-300">NIS2 · DORA · ISO</div>
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Evidence</div>
                <div className="font-bold text-emerald-300">Auto PDF Sync</div>
              </div>
            </div>

            <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-rose-200 overflow-x-auto leading-relaxed">
              {CISO_ASSISTANT_SNIPPET}
            </pre>
          </div>
        </div>
      )}
    </section>
  );
};
