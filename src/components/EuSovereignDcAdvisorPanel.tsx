import React, { useMemo, useState } from 'react';
import {
  Building2,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Filter,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Search,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';

type CustodyMission =
  | 'ALL'
  | 'AIRGAP_DEFENSE'
  | 'DORA_FINANCIAL'
  | 'SOVEREIGN_AI'
  | 'HYBRID_HYPERSCALER';

type StandardFilter = 'ALL' | 'SECNUMCLOUD' | 'BSI_C5' | 'AIRGAP' | 'COLOCATION';
type CloudActFilter = 'ALL' | 'ABSOLUTE' | 'TRUSTED_SHIELD';

interface EuSovereignProvider {
  id: string;
  name: string;
  parentGroup: string;
  hqCountry: string;
  onPremModel: string;
  certifications: string[];
  cloudActImmunity: 'ABSOLUTE' | 'TRUSTED_SHIELD';
  airGapReady: boolean;
  isColocationCage: boolean;
  missions: Exclude<CustodyMission, 'ALL'>[];
  datacenterLocations: string;
  hsmIntegration: string;
  keyStrength: string;
  iacCompatibility: string;
  recommendedFor: string;
}

const EU_SOVEREIGN_PROVIDERS: EuSovereignProvider[] = [
  {
    id: 'dassault-outscale',
    name: 'Dassault Systèmes OUTSCALE',
    parentGroup: 'Dassault Systèmes SE (France)',
    hqCountry: 'France (EU)',
    onPremModel: 'TINA OS On-Premise & Dedicated Sovereign Regions (Air-Gap Enclaves)',
    certifications: ['ANSSI SecNumCloud 3.2', 'ISO 27001/27017/27018', 'HDS', 'CISPE'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: true,
    isColocationCage: false,
    missions: ['AIRGAP_DEFENSE', 'DORA_FINANCIAL', 'SOVEREIGN_AI'],
    datacenterLocations: 'Paris (eu-west-2), Cloudgouv-eu-west-1, Dedicated Customer DCs',
    hsmIntegration: 'Customer-owned Open-Source HSM (Nitrokey NetHSM / CrypTech) / HYOK via PKCS#11 v3.0 & Dedicated KMS',
    keyStrength:
      'First IaaS qualified SecNumCloud 3.2; full TINA OS appliance stack deployable inside customer-owned defense or OIV data centers.',
    iacCompatibility: 'AWS EC2/S3-compatible APIs (OOS), Terraform Provider, OpenShift/K8s',
    recommendedFor:
      'OIV/OSE critical infrastructure, defense primes, 3DEXPERIENCE industrial twins, and air-gapped sovereign AI.',
  },
  {
    id: 'ovhcloud-opcp',
    name: 'OVHcloud (OPCP & SecNumCloud)',
    parentGroup: 'OVH Groupe SA (France)',
    hqCountry: 'France (EU)',
    onPremModel: 'On-Premises Cloud Platform (OPCP) Hardware Racks + Bare Metal Pod',
    certifications: ['ANSSI SecNumCloud 3.2', 'BSI C5', 'ISO 27001', 'HDS', 'PCI-DSS'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: true,
    isColocationCage: false,
    missions: ['AIRGAP_DEFENSE', 'DORA_FINANCIAL'],
    datacenterLocations: 'Gravelines (GRA), Strasbourg (SBG), Roubaix (RBX), Limburg (DE)',
    hsmIntegration: 'Dedicated Bare Metal HSM-7 racks + HYOK Key Management Service',
    keyStrength:
      'Vertically integrated European hardware manufacturing with water-cooled OPCP private racks installed on customer premises.',
    iacCompatibility: 'OpenStack, VMware VCF, Kubernetes, Terraform, S3 Object Storage',
    recommendedFor:
      'DORA banking cores, sovereign bare-metal firewall clusters, and cost-efficient European private cloud.',
  },
  {
    id: 'cloud-temple',
    name: 'Cloud Temple',
    parentGroup: 'Cloud Temple SAS (France · Independent)',
    hqCountry: 'France (EU)',
    onPremModel: 'SecNumCloud Dedicated Private IaaS/PaaS & On-Premises Managed Enclaves',
    certifications: ['ANSSI SecNumCloud 3.2', 'ISO 27001', 'HDS'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: false,
    isColocationCage: false,
    missions: ['DORA_FINANCIAL'],
    datacenterLocations: 'Paris (Equinix / Data4 Sovereign Suites), Lyon, Marseille',
    hsmIntegration: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) & SecNumCloud-isolated dedicated KMS partitions',
    keyStrength:
      'Independent French sovereign IaaS/PaaS tailored for regulated finance, ministries, and enterprise VMware/OpenShift migrations.',
    iacCompatibility: 'Terraform, OpenShift, VMware Sovereign Cloud, Ansible',
    recommendedFor:
      'French public-sector agencies, insurers, and Tier-1 banks needing fast SecNumCloud 3.2 migration.',
  },
  {
    id: 'numspot',
    name: 'NumSpot',
    parentGroup: 'Banque des Territoires · La Poste · 3DS OUTSCALE · Bouygues',
    hqCountry: 'France (EU)',
    onPremModel: 'Sovereign Cloud IaaS/PaaS built on Dassault Systèmes OUTSCALE Engine',
    certifications: ['ANSSI SecNumCloud 3.2', 'ISO 27001', 'HDS', 'Gaia-X Aligned'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: false,
    isColocationCage: false,
    missions: ['DORA_FINANCIAL', 'SOVEREIGN_AI'],
    datacenterLocations: 'Paris Metropolitan Sovereign Regions (Multi-AZ)',
    hsmIntegration: 'French-operated HSM-backed KMS with HYOK customer root keys',
    keyStrength:
      'Public-private French institutional backing combining OUTSCALE sovereign IaaS with managed Kubernetes, DBaaS, and AI services.',
    iacCompatibility: 'Kubernetes, Terraform, S3 API, PostgreSQL / Harbor Managed PaaS',
    recommendedFor:
      'European public institutions, healthcare networks, and financial groups requiring sovereign PaaS.',
  },
  {
    id: 'stackit-schwarz',
    name: 'STACKIT (Schwarz Digits)',
    parentGroup: 'Schwarz Group (Germany)',
    hqCountry: 'Germany (EU)',
    onPremModel: 'Dedicated Sovereign Private Racks & German/Austrian Sovereign Regions',
    certifications: ['BSI C5', 'ISO 27001', 'ISO 27017/27018', 'GDPR Strict'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: true,
    isColocationCage: false,
    missions: ['DORA_FINANCIAL', 'SOVEREIGN_AI'],
    datacenterLocations: 'St. Leon-Rot (DE), Ostfildern (DE), Austria (AT) Sovereign Sites',
    hsmIntegration: 'Utimaco / Open-Source HSM (Nitrokey NetHSM) German-jurisdiction HSM partitions + PKCS#11',
    keyStrength:
      'Battle-tested German enterprise cloud built by Europe’s largest retailer (Lidl/Kaufland) with zero non-EU shareholding.',
    iacCompatibility: 'OpenStack, SKE (Kubernetes), Terraform, S3 Object Storage, Aleph Alpha AI',
    recommendedFor:
      'DACH critical infrastructure (KRITIS), automotive/industrial OT, and BSI C5 regulated enterprises.',
  },
  {
    id: 'scaleway-iliad',
    name: 'Scaleway (Iliad Group)',
    parentGroup: 'Iliad Group (France)',
    hqCountry: 'France (EU)',
    onPremModel: 'Elastic Metal Bare Metal Clusters & Eco-DC Dedicated Enclaves',
    certifications: ['ISO 27001', 'HDS', 'EU EED 2023/1791 Low-PUE DC5'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: false,
    isColocationCage: false,
    missions: ['SOVEREIGN_AI', 'DORA_FINANCIAL'],
    datacenterLocations: 'Paris DC5 (Adiabatic), Amsterdam (NL), Warsaw (PL)',
    hsmIntegration: 'Dedicated Bare Metal HSM passthrough + EU KMS',
    keyStrength:
      'Leading European AI GPU supercomputing (H100/L40S) inside ultra-low PUE adiabatic Paris DC5 under French jurisdiction.',
    iacCompatibility: 'Terraform, Kapsule K8s, Bare Metal API, S3-compatible Storage',
    recommendedFor:
      'Sovereign AI inference/training, Green DC EED reporting, and pan-EU multi-region edge compute.',
  },
  {
    id: 's3ns-thales',
    name: 'S3NS (Open-Source HSM (Nitrokey NetHSM) + Google Cloud)',
    parentGroup: 'Open-Source HSM (Nitrokey NetHSM) SA Majority-Controlled JV (France)',
    hqCountry: 'France (EU)',
    onPremModel: 'PREMI3NS SecNumCloud Trusted-Shield Regions operated solely by Open-Source HSM (Nitrokey NetHSM)',
    certifications: ['ANSSI SecNumCloud 3.2 (PREMI3NS)', 'ISO 27001', 'DORA Ready'],
    cloudActImmunity: 'TRUSTED_SHIELD',
    airGapReady: false,
    isColocationCage: false,
    missions: ['HYBRID_HYPERSCALER', 'DORA_FINANCIAL'],
    datacenterLocations: '3 Dedicated French Data Centers (Paris Region)',
    hsmIntegration: 'Open-Source KMS (OpenBao / Vault + SoftHSMv2) & Open-Source HSM (NetHSM / SoftHSMv2) External Key Manager (EKM) in France',
    keyStrength:
      'Combines Google Cloud engineering with French legal/operational ring-fencing and Customer-controlled Open-Source HSM external encryption keys.',
    iacCompatibility: 'GKE, BigQuery, Cloud SQL, Terraform Google Provider',
    recommendedFor:
      'Enterprises standardizing on Google Cloud / Firebase tooling that require French SecNumCloud operational sovereignty.',
  },
  {
    id: 'bleu-capgemini-orange',
    name: 'Bleu (Capgemini + Orange)',
    parentGroup: 'Capgemini & Orange Independent French Company',
    hqCountry: 'France (EU)',
    onPremModel: 'Sovereign Ring-Fenced Microsoft Azure & M365 Regions in France',
    certifications: ['ANSSI SecNumCloud Qualification Track', 'ISO 27001', 'GDPR'],
    cloudActImmunity: 'TRUSTED_SHIELD',
    airGapReady: false,
    isColocationCage: false,
    missions: ['HYBRID_HYPERSCALER'],
    datacenterLocations: 'Dedicated French Sovereign Sites (Independent of Azure Global)',
    hsmIntegration: 'French-operated HSM Key Vault & sovereign identity control plane',
    keyStrength:
      'Allows French OIV/OSE organizations running Microsoft Entra/M365/Azure to isolate operations inside an EU-owned legal entity.',
    iacCompatibility: 'Azure ARM / Bicep, Terraform AzureRM, AKS, Microsoft Sentinel',
    recommendedFor:
      'Hybrid Microsoft enterprises requiring sovereign EU administrative boundaries for workplace & Azure workloads.',
  },
  {
    id: 'eu-sovereign-colocation',
    name: 'Data4 / Maincubes / Interxion Sovereign Cages',
    parentGroup: 'EU Sovereign Colocation Facilities (FR / DE / NL / LU)',
    hqCountry: 'France · Germany · Netherlands',
    onPremModel: 'Customer-Owned Hardware Cages (OpenBSD Firewalls, Open-Source HSM (NetHSM / CrypTech), Air-Gap K8s)',
    certifications: ['EN 50600 Class 3/4', 'BSI C5', 'ISO 27001', 'Tier III/IV', 'HDS'],
    cloudActImmunity: 'ABSOLUTE',
    airGapReady: true,
    isColocationCage: true,
    missions: ['AIRGAP_DEFENSE', 'DORA_FINANCIAL', 'SOVEREIGN_AI'],
    datacenterLocations: 'Paris Marcoussis (Data4), Frankfurt FRA01 (Maincubes), Marseille/AMS',
    hsmIntegration: 'Physical Customer-Owned Open-Source HSM (Nitrokey NetHSM / CrypTech) / Utimaco Appliances (Direct Fiber)',
    keyStrength:
      'Maximum physical sovereignty: zero shared hypervisor, biometric mantrap cages, and direct dark-fiber optical diodes.',
    iacCompatibility: 'Bare-Metal OpenBSD/FreeBSD/Linux, Harvester/Proxmox, Ceph, Bare-Metal K8s',
    recommendedFor:
      'Classified defense enclaves, central banks, and sovereign XDR deployments demanding full hardware ownership.',
  },
];

interface BlueprintPillar {
  id: string;
  title: string;
  regulatoryMap: string;
  summary: string;
  checklist: string[];
  snippetLabel: string;
  snippet: string;
}

const ONPREM_BLUEPRINT_PILLARS: BlueprintPillar[] = [
  {
    id: 'custody-cloud-act',
    title: '1. Custody Tier & US CLOUD Act Immunity',
    regulatoryMap: 'ANSSI SecNumCloud 3.2 · NIS2 · DORA Art. 28',
    summary:
      'Separate workloads into Absolute EU Custody (OUTSCALE TINA OS, OVHcloud OPCP, STACKIT, or customer colocation cages) vs. Trusted-Shield Hybrid Bridges (S3NS, Bleu).',
    checklist: [
      'Verify <24% non-EU shareholding & EU-only support personnel for Tier-0 SOC & identity enclaves',
      'Map DORA Critical ICT Third-Party Provider (CTPP) register and contractual sovereign exit clauses',
      'Deploy primary & DR clusters across two EU member states (e.g., Paris La Défense + Frankfurt DE-CIX)',
    ],
    snippetLabel: 'terraform-outscale-sovereign.tf',
    snippet: `provider "outscale" {
  region    = "cloudgouv-eu-west-1" # ANSSI SecNumCloud 3.2 Qualified
  endpoints { api = "https://api.cloudgouv-eu-west-1.outscale.com/api/v1" }
}
resource "outscale_net" "aegiscore_enclave" {
  ip_range = "10.240.0.0/16" # Isolated Sovereign SOC & Firewall Enclave
}`,
  },
  {
    id: 'sovereign-hyok-hsm',
    title: '2. Sovereign Cryptographic Control (HYOK + FIPS 140-3 L3 HSM-7)',
    regulatoryMap: 'FIPS 140-3 L3 · PKCS#11 v3.0 · NIST FIPS 203/204/205',
    summary:
      'Keep root keys strictly inside customer-controlled Open-Source HSM (Nitrokey NetHSM / CrypTech) or Utimaco appliances with CKA_EXTRACTABLE=FALSE and 3-of-5 Shamir Quorum quorum custody.',
    checklist: [
      'Enforce Hold-Your-Own-Key (HYOK) so cloud hypervisors never hold plaintext DEKs or TLS private keys',
      'Enable Hybrid Post-Quantum TLS 1.3 (X25519MLKEM768) and ML-DSA-65 signed WORM audit receipts',
      'Automate 90-day PKCS#11 C_GenerateKeyPair rotation ceremonies mirrored to immutable audit storage',
    ],
    snippetLabel: 'pkcs11-nethsm-softhsm2.cnf',
    snippet: `[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
pkcs11-module-token-label = AEGIS_PQC_ROOT_PAR01
# Enforce FIPS 140-3 L3 non-extractable hardware seal:
# CKA_SENSITIVE=TRUE | CKA_EXTRACTABLE=FALSE | PED_QUORUM=3-of-5`,
  },
  {
    id: 'airgap-supply-chain',
    title: '3. Air-Gapped Supply Chain & Hardware Optical Data Diodes',
    regulatoryMap: 'ANSSI Air-Gap Guide · ISO/IEC 27001 A.8 · NATO TEMPEST',
    summary:
      'Eliminate runtime internet dependencies by mirroring verified containers, OS packages, threat intel feeds, and PKI into an internal offline registry.',
    checklist: [
      'Mirror signed OCI images into internal Harbor registry verified via Cosign + SPDX/CycloneDX SBOM',
      'Route outbound SOC telemetry through unidirectional optical data diodes (zero inbound TCP path)',
      'Run local Keycloak OIDC + FIDO2 WebAuthn hardware token verification independent of public IdPs',
    ],
    snippetLabel: 'airgap-harbor-diode-sync.sh',
    snippet: `# 1. Verify signed release bundle & SBOM before diode transfer
cosign verify --key pkcs11:token=AEGIS_PQC_ROOT_PAR01 harbor.local/aegiscore:v3.0
# 2. Push verified bundle to isolated internal Harbor OCI registry
skopeo copy --all oci-archive:aegiscore-v3.0.tar docker://harbor.internal/soc/aegiscore:v3.0`,
  },
  {
    id: 'dora-exit-portability',
    title: '4. DORA Exit Portability & Vendor-Neutral Sovereign IaC',
    regulatoryMap: 'EU DORA Art. 28(8) · EU Data Act · Gaia-X Portability',
    summary:
      'Build every on-premises and sovereign cloud stack on open primitives (Terraform, OCI containers, Kubernetes, S3-compatible OOS/Ceph) to guarantee 30-day exit portability.',
    checklist: [
      'Avoid proprietary cloud APIs; standardize on Kubernetes, PostgreSQL, and S3-compatible OOS/Ceph',
      'Maintain tested cold-standby Terraform state for failover between OUTSCALE, OVHcloud, and STACKIT',
      'Run quarterly DORA ICT Exit & Failover drills with cryptographically timestamped recovery evidence',
    ],
    snippetLabel: 'dora-exit-portability-manifest.yaml',
    snippet: `apiVersion: aegiscore.eu/v1
kind: SovereignExitProfile
metadata:
  name: dora-art28-portability-plan
spec:
  primaryProvider: dassault-outscale-secnumcloud
  failoverTargets: [ovhcloud-opcp-gra, stackit-de-c5, data4-paris-cage]
  rtoTargetMinutes: 30
  storageProtocol: s3-compatible-oos-ceph`,
  },
];

export const EuSovereignDcAdvisorPanel: React.FC = () => {
  const [mission, setMission] = useState<CustodyMission>('ALL');
  const [standardFilter, setStandardFilter] = useState<StandardFilter>('ALL');
  const [cloudActFilter, setCloudActFilter] = useState<CloudActFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [checkedItems, setCheckedItems] = useState<Record<string, boolean>>({
    'custody-cloud-act-0': true,
    'sovereign-hyok-hsm-0': true,
    'sovereign-hyok-hsm-1': true,
    'airgap-supply-chain-0': true,
    'dora-exit-portability-0': true,
  });
  const [copiedPillarId, setCopiedPillarId] = useState<string | null>(null);

  const filteredProviders = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return EU_SOVEREIGN_PROVIDERS.filter((p) => {
      if (mission !== 'ALL' && !p.missions.includes(mission)) return false;
      if (standardFilter === 'SECNUMCLOUD') {
        const hasSnc = p.certifications.some((c) => c.toLowerCase().includes('secnumcloud'));
        if (!hasSnc) return false;
      } else if (standardFilter === 'BSI_C5') {
        const hasC5 = p.certifications.some((c) => c.toLowerCase().includes('bsi c5'));
        if (!hasC5) return false;
      } else if (standardFilter === 'AIRGAP' && !p.airGapReady) {
        return false;
      } else if (standardFilter === 'COLOCATION' && !p.isColocationCage) {
        return false;
      }
      if (cloudActFilter !== 'ALL' && p.cloudActImmunity !== cloudActFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.parentGroup.toLowerCase().includes(q) ||
        p.onPremModel.toLowerCase().includes(q) ||
        p.datacenterLocations.toLowerCase().includes(q) ||
        p.certifications.join(' ').toLowerCase().includes(q) ||
        p.recommendedFor.toLowerCase().includes(q)
      );
    });
  }, [mission, standardFilter, cloudActFilter, searchQuery]);

  const totalChecklistCount = ONPREM_BLUEPRINT_PILLARS.reduce(
    (sum, p) => sum + p.checklist.length,
    0
  );
  const completedChecklistCount = Object.values(checkedItems).filter(Boolean).length;
  const readinessPct = Math.round((completedChecklistCount / totalChecklistCount) * 100);

  const handleToggleChecklist = (key: string) => {
    setCheckedItems((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleCopySnippet = async (pillar: BlueprintPillar) => {
    try {
      await navigator.clipboard.writeText(pillar.snippet);
      setCopiedPillarId(pillar.id);
      window.setTimeout(() => setCopiedPillarId(null), 2000);
    } catch {
      // Clipboard fallback silently ignored in sandboxed iframes
    }
  };

  return (
    <div className="space-y-5">
      {/* Header & Mission Selector */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-cyan-300">
              <Globe className="w-3.5 h-3.5 text-cyan-400" />
              <span className="uppercase tracking-wider font-semibold">
                EU Sovereign Data Centers &amp; On-Premises Implementation Advisor
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-emerald-300">SecNumCloud 3.2 · BSI C5 · NIS2 · DORA</span>
            </div>
            <h3 className="text-base font-bold text-slate-100">
              Dassault Systèmes OUTSCALE &amp; European Sovereign Cloud / Colocation Matrix
            </h3>
            <p className="text-xs text-slate-400 max-w-3xl">
              Compare sovereign EU providers, dedicated on-premises appliances (TINA OS, OVHcloud
              OPCP), and air-gapped colocation cages against US CLOUD Act immunity, HYOK HSM-7
              custody, and DORA exit portability.
            </p>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-xl px-4 py-2.5 shrink-0">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              On-Premises Readiness
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-emerald-300 tabular-nums">
                {readinessPct}%
              </span>
              <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                ({completedChecklistCount}/{totalChecklistCount} controls)
              </span>
            </div>
          </div>
        </div>

        {/* Interactive Mission Profile Buttons */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/70">
          <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 mr-1">
            Workload Mission:
          </span>
          {(
            [
              { id: 'ALL', label: 'All EU Sovereign Options (9)' },
              { id: 'AIRGAP_DEFENSE', label: 'Air-Gap / Defense / OIV' },
              { id: 'DORA_FINANCIAL', label: 'DORA / NIS2 Financial Core' },
              { id: 'SOVEREIGN_AI', label: 'Sovereign AI & Industrial Twin' },
              { id: 'HYBRID_HYPERSCALER', label: 'Trusted-Shield Hyperscaler Bridge' },
            ] as Array<{ id: CustodyMission; label: string }>
          ).map((item) => {
            const active = mission === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setMission(item.id)}
                className={`px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        {/* Compliance, CLOUD Act & Search Filters */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pt-2 border-t border-slate-800/70">
          <div className="flex flex-wrap items-center gap-2">
            <Filter className="w-3.5 h-3.5 text-slate-500" />
            <select
              value={standardFilter}
              onChange={(e) => setStandardFilter(e.target.value as StandardFilter)}
              aria-label="Filter EU sovereign providers by compliance standard"
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Certifications &amp; Models</option>
              <option value="SECNUMCLOUD">ANSSI SecNumCloud 3.2</option>
              <option value="BSI_C5">German BSI C5</option>
              <option value="AIRGAP">Air-Gap / On-Premises Appliance</option>
              <option value="COLOCATION">Sovereign Colocation Cage</option>
            </select>

            <select
              value={cloudActFilter}
              onChange={(e) => setCloudActFilter(e.target.value as CloudActFilter)}
              aria-label="Filter by US CLOUD Act immunity level"
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All CLOUD Act Tiers</option>
              <option value="ABSOLUTE">Absolute EU Ownership Immunity</option>
              <option value="TRUSTED_SHIELD">Trusted-Shield JV Ring-Fence</option>
            </select>
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search OUTSCALE, TINA OS, OVH, STACKIT..."
              className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 w-full sm:w-72"
            />
          </div>
        </div>
      </div>

      {/* Provider Comparison Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
        {filteredProviders.length === 0 ? (
          <div className="lg:col-span-2 xl:col-span-3 bg-slate-900/80 border border-slate-800 rounded-2xl p-8 text-center text-xs font-mono text-slate-400">
            No EU sovereign providers match your current filter selection.
          </div>
        ) : (
          filteredProviders.map((provider) => {
            const isOutscale = provider.id === 'dassault-outscale';
            const isAbsolute = provider.cloudActImmunity === 'ABSOLUTE';

            return (
              <div
                key={provider.id}
                className={`bg-slate-900/85 border rounded-2xl p-4 flex flex-col justify-between gap-3.5 transition-colors ${
                  isOutscale
                    ? 'border-cyan-500/50'
                    : 'border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[10px] font-mono text-slate-400">
                        {provider.hqCountry} · {provider.parentGroup}
                      </div>
                      <h4 className="text-sm font-bold text-slate-100 mt-0.5 flex items-center gap-1.5">
                        {provider.isColocationCage ? (
                          <Building2 className="w-4 h-4 text-cyan-400 shrink-0" />
                        ) : (
                          <Server className="w-4 h-4 text-cyan-400 shrink-0" />
                        )}
                        <span className="truncate">{provider.name}</span>
                      </h4>
                    </div>
                    <span
                      className={`shrink-0 px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${
                        isAbsolute
                          ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                          : 'bg-amber-500/15 border-amber-500/45 text-amber-200'
                      }`}
                    >
                      {isAbsolute ? 'CLOUD ACT IMMUNE' : 'TRUSTED SHIELD'}
                    </span>
                  </div>

                  {/* On-Premises & Dedicated Deployment Model */}
                  <div className="rounded-xl bg-slate-950/75 border border-slate-800/90 p-2.5 space-y-1">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-300">
                      On-Premises / Dedicated Model
                    </div>
                    <div className="text-xs font-medium text-slate-200">{provider.onPremModel}</div>
                  </div>

                  {/* Key Architectural Metadata */}
                  <div className="space-y-1.5 text-[11px]">
                    <p className="text-slate-300 leading-relaxed">{provider.keyStrength}</p>
                    <div className="font-mono text-[10px] text-slate-400 space-y-1 pt-1 border-t border-slate-800/70">
                      <div>
                        <span className="text-slate-500">Sites: </span>
                        <span className="text-slate-300">{provider.datacenterLocations}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">HSM / HYOK: </span>
                        <span className="text-emerald-300">{provider.hsmIntegration}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">IaC Stack: </span>
                        <span className="text-cyan-300">{provider.iacCompatibility}</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Footer Certifications & Air-Gap Status */}
                <div className="pt-2.5 border-t border-slate-800/80 space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                    {provider.certifications.map((cert) => (
                      <span
                        key={cert}
                        className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300"
                      >
                        {cert}
                      </span>
                    ))}
                    {provider.airGapReady && (
                      <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/40 text-cyan-200 font-semibold">
                        Air-Gap Ready
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    <span className="text-slate-500 font-mono uppercase text-[10px]">Best For: </span>
                    {provider.recommendedFor}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* 4-Pillar On-Premises & Air-Gapped Implementation Blueprint */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <div>
            <h4 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>4-Pillar On-Premises &amp; Air-Gapped Implementation Blueprint</span>
            </h4>
            <p className="text-xs text-slate-400 mt-0.5">
              Interactive engineering checklist with copyable sovereign IaC, PKCS#11 HSM-7, air-gap
              registry, and DORA Art. 28 exit-portability configs.
            </p>
          </div>
          <span className="text-[11px] font-mono text-cyan-300 tabular-nums">
            {completedChecklistCount}/{totalChecklistCount} Controls Verified
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {ONPREM_BLUEPRINT_PILLARS.map((pillar) => {
            const isCopied = copiedPillarId === pillar.id;
            return (
              <div
                key={pillar.id}
                className="bg-slate-950/75 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3.5"
              >
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h5 className="text-xs font-bold text-slate-100">{pillar.title}</h5>
                    <span className="text-[10px] font-mono text-cyan-300">
                      {pillar.regulatoryMap}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{pillar.summary}</p>

                  {/* Interactive Readiness Checklist */}
                  <div className="space-y-1.5 pt-1">
                    {pillar.checklist.map((item, idx) => {
                      const key = `${pillar.id}-${idx}`;
                      const checked = Boolean(checkedItems[key]);
                      return (
                        <button
                          key={key}
                          type="button"
                          onClick={() => handleToggleChecklist(key)}
                          className={`w-full text-left flex items-start gap-2 px-2.5 py-2 rounded-lg border text-[11px] transition-colors cursor-pointer ${
                            checked
                              ? 'bg-emerald-500/10 border-emerald-500/35 text-slate-200'
                              : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                          }`}
                        >
                          <span
                            className={`mt-0.5 w-4 h-4 rounded flex items-center justify-center shrink-0 border ${
                              checked
                                ? 'bg-emerald-500/25 border-emerald-400 text-emerald-300'
                                : 'bg-slate-950 border-slate-700 text-transparent'
                            }`}
                          >
                            <Check className="w-3 h-3" />
                          </span>
                          <span className="leading-snug">{item}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Copyable Sovereign Config Snippet */}
                <div className="rounded-lg bg-slate-950 border border-slate-800 overflow-hidden">
                  <div className="px-3 py-1.5 border-b border-slate-800 flex items-center justify-between text-[10px] font-mono text-slate-400">
                    <span className="inline-flex items-center gap-1.5 text-slate-300">
                      <Terminal className="w-3 h-3 text-cyan-400" />
                      {pillar.snippetLabel}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopySnippet(pillar)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 cursor-pointer"
                    >
                      {isCopied ? (
                        <>
                          <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3 text-slate-400" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="p-3 text-[10px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                    {pillar.snippet}
                  </pre>
                </div>
              </div>
            );
          })}
        </div>

        {/* Summary Reference Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
            <span>HYOK Root Custody: Open-Source HSM (Nitrokey NetHSM / CrypTech) / Utimaco</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
            <span>Air-Gap Ready: TINA OS · OVHcloud OPCP · Data4 / Maincubes Cages</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-amber-400" />
            <Lock className="w-3.5 h-3.5 text-emerald-400" />
            <span>Zero Hyperscaler Lock-In</span>
          </span>
        </div>
      </div>
    </div>
  );
};
