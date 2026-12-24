import React, { useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Cpu,
  Layers,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

interface LandingArchitectureDiagramsShowcaseProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
}

type DiagramId =
  | 'hyperscale_fleet'
  | 'vxlan_geneve_fabric'
  | 'purdue_zt_microseg'
  | 'ransomware_soar_sequence'
  | 'togaf_sabsa_enterprise'
  | 'hsm7_mldsa_zeroization';

type CanaryWaveMode = 'wave1' | 'wave2' | 'wave3';
type FabricMode = 'dual' | 'vxlan' | 'geneve';
type PurduePosture = 'enforcing' | 'lockdown';
type SoarPhaseId = 'detect' | 'forecast' | 'isolate' | 'custody';
type TogafStageId = 'vision_ab' | 'data_c' | 'tech_d' | 'gov_gh';
type HsmPostureId = 'synced' | 'mldsa_sign' | 'zeroize_drill';

const DIAGRAM_CATALOG: {
  id: DiagramId;
  num: string;
  shortLabel: string;
  title: string;
  subtitle: string;
  standards: string;
  launchTab: AppNavTab;
  launchLabel: string;
}[] = [
  {
    id: 'hyperscale_fleet',
    num: '01',
    shortLabel: '15,000+ Multi-Tenant Fleet',
    title: 'Hyperscale Multi-Tenant Firewall Control Plane & 3-Wave Canary Rollout',
    subtitle:
      'Orchestrates 15,000+ heterogeneous kernel firewalls across six sovereign tenant VRFs with cryptographic SPIFFE identity and automated canary rollback.',
    standards: 'TOGAF Phase D · VRF / 24-bit VNI · SPIFFE/SPIRE mTLS · < 1.2s Convergence',
    launchTab: 'firewalls',
    launchLabel: 'Open 15,000+ Firewall Fleet Console',
  },
  {
    id: 'vxlan_geneve_fabric',
    num: '02',
    shortLabel: 'VXLAN & GENEVE Overlay Fabric',
    title: 'Multi-Tenant VXLAN (RFC 7348) & GENEVE (RFC 8926) Spine-Leaf Decapsulation Fabric',
    subtitle:
      'Inspects outer UDP/4789 VXLAN and UDP/6081 GENEVE tunnels at line rate, validating 24-bit VNIs, critical-bit TLV security tags, and Geo-IP VTEP allowlists.',
    standards: 'TOGAF Phase D · RFC 7348 VXLAN · RFC 8926 GENEVE · BGP EVPN · D3 Geo-IP',
    launchTab: 'firewalls',
    launchLabel: 'Inspect Live Geo-IP & VXLAN/GENEVE Map',
  },
  {
    id: 'purdue_zt_microseg',
    num: '03',
    shortLabel: 'IT ↔ DMZ ↔ OT Microsegmentation',
    title: 'Zero Trust Agents & Purdue Model (L0–L5) IT Campus / DMZ / OT SCADA Isolation',
    subtitle:
      'Eliminates flat east-west trust by pairing workload Zero Trust agents with explicit conduit allowlists and hardware-enforced lateral blocks across IT, DMZ, and OT.',
    standards: 'SABSA Physical · IEC 62443-3-3 · Purdue L0–L5 · SPIFFE SVID · SMB/Modbus Guards',
    launchTab: 'zero_trust_agents',
    launchLabel: 'Open Zero Trust Agents Hub',
  },
  {
    id: 'ransomware_soar_sequence',
    num: '04',
    shortLabel: 'Autonomous Ransomware SOAR',
    title: 'Sub-1.2s Autonomous Ransomware Containment & Multi-OS Kernel Isolation Sequence',
    subtitle:
      'Correlates behavioral EDR/Zero-Trust alerts with blast-radius simulation before pushing parallel atomic drops across BSD, Linux, NSX-T, VXLAN/GENEVE, and BGP RTBH.',
    standards: 'TOGAF Phase G · MITRE ATT&CK · RFC 7999 RTBH · OpenBSD PF · Linux eBPF',
    launchTab: 'soar',
    launchLabel: 'Launch Autonomous SOAR Playbooks',
  },
  {
    id: 'togaf_sabsa_enterprise',
    num: '05',
    shortLabel: 'TOGAF 10 ADM & SABSA Matrix',
    title: 'TOGAF 10 ADM (Phases A–H) & SABSA Enterprise Sovereign Security Blueprint',
    subtitle:
      'Aligns Board Risk Governance (Phase A–B), Cryptographic Data Architecture (Phase C), Multi-OS Kernel & Sovereign EU DC Infrastructure (Phase D), and Continuous Zeroization & Compliance Governance (Phase G–H).',
    standards: 'TOGAF 10 ADM · SABSA 6-Layer · ArchiMate 3.2 · EU NIS2 / DORA / SecNumCloud 3.2',
    launchTab: 'architecture',
    launchLabel: 'Open TOGAF 10 & System Architecture Lab',
  },
  {
    id: 'hsm7_mldsa_zeroization',
    num: '06',
    shortLabel: 'Open-Source HSM (NetHSM / CrypTech), ML-DSA-65 & Zeroize',
    title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0, ML-DSA-65 Certificate Chain & Partition Zeroization Mesh',
    subtitle:
      'Hardware-enforced FIPS 140-3 Level 3 root of trust across 4 EU sovereign HSM-7 nodes with 4-tier NIST FIPS 204 ML-DSA-65 signing chains, pulsing HA health telemetry, and NIST SP 800-88 partition zeroization.',
    standards: 'FIPS 140-3 L3 · PKCS#11 v3.0 · NIST FIPS 204 ML-DSA-65 · NIST SP 800-88 Purge',
    launchTab: 'pam_microseg_hub',
    launchLabel: 'Open PKCS#11 HSM-7 & Proof Inspector',
  },
];

function buildArchimateForDiagram(id: DiagramId): ArchimateModelSpec {
  if (id === 'hyperscale_fleet') {
    return {
      modelId: 'aegiscore-hyperscale-fleet-15k',
      modelName: 'AegisCore 15,000+ Multi-Tenant Firewall Control Plane',
      documentation: 'Multi-tenant VRF/VNI hyperscale firewall orchestration with 3-wave canary deployment.',
      viewName: 'Hyperscale Multi-Tenant Firewall Architecture',
      nodes: [
        { id: 'n-tenants', name: '6 Sovereign Tenants (VRF/VNI)', type: 'BusinessActor', x: 30, y: 40, w: 180, h: 70 },
        { id: 'n-compiler', name: 'SPIFFE mTLS Policy Compiler', type: 'ApplicationComponent', x: 250, y: 40, w: 190, h: 70 },
        { id: 'n-canary', name: '3-Wave Canary Rollout (1% -> 10% -> 100%)', type: 'TechnologyService', x: 480, y: 40, w: 220, h: 70 },
        { id: 'n-dataplane', name: '15,000+ Multi-OS Kernel Firewalls', type: 'Node', x: 740, y: 40, w: 210, h: 70 },
      ],
      relationships: [
        { id: 'r-1', type: 'Triggering', sourceId: 'n-tenants', targetId: 'n-compiler', name: 'Tenant Policy Intent' },
        { id: 'r-2', type: 'Flow', sourceId: 'n-compiler', targetId: 'n-canary', name: 'Signed Rule Bundles' },
        { id: 'r-3', type: 'Serving', sourceId: 'n-canary', targetId: 'n-dataplane', name: 'Atomic Kernel Sync (<1.2s)' },
      ],
    };
  }
  if (id === 'vxlan_geneve_fabric') {
    return {
      modelId: 'aegiscore-vxlan-geneve-overlay',
      modelName: 'AegisCore VXLAN (RFC 7348) & GENEVE (RFC 8926) Overlay Fabric',
      documentation: 'Spine-leaf multi-tenant overlay architecture with UDP/4789 VXLAN and UDP/6081 GENEVE TLV inspection.',
      viewName: 'VXLAN & GENEVE Spine-Leaf Overlay Architecture',
      nodes: [
        { id: 'n-spine', name: 'BGP EVPN Spine & Underlay ECMP', type: 'CommunicationNetwork', x: 40, y: 30, w: 260, h: 65 },
        { id: 'n-vxlan', name: 'VXLAN VTEP Gateway (UDP/4789)', type: 'Node', x: 40, y: 140, w: 210, h: 70 },
        { id: 'n-geneve', name: 'GENEVE TEP & TLV Parser (UDP/6081)', type: 'Node', x: 290, y: 140, w: 230, h: 70 },
        { id: 'n-fw', name: 'Geo-IP & VRF Microseg Firewall', type: 'SystemSoftware', x: 560, y: 140, w: 220, h: 70 },
      ],
      relationships: [
        { id: 'r-v1', type: 'Flow', sourceId: 'n-spine', targetId: 'n-vxlan', name: 'Underlay IP/UDP 4789' },
        { id: 'r-v2', type: 'Flow', sourceId: 'n-spine', targetId: 'n-geneve', name: 'Underlay IP/UDP 6081' },
        { id: 'r-v3', type: 'Triggering', sourceId: 'n-vxlan', targetId: 'n-fw', name: '24-bit VNI Decap' },
        { id: 'r-v4', type: 'Triggering', sourceId: 'n-geneve', targetId: 'n-fw', name: 'VNI + Critical TLV Context' },
      ],
    };
  }
  if (id === 'purdue_zt_microseg') {
    return {
      modelId: 'aegiscore-purdue-zero-trust',
      modelName: 'AegisCore Purdue L0-L5 IT/DMZ/OT Zero Trust Microsegmentation',
      documentation: 'Zero Trust Identity Agents enforcing strict IT Campus, Industrial DMZ, and OT SCADA boundaries.',
      viewName: 'Purdue Model Zero Trust Microsegmentation',
      nodes: [
        { id: 'n-it', name: 'Level 4/5 IT Campus (Zero Trust Agents)', type: 'Node', x: 40, y: 40, w: 220, h: 70 },
        { id: 'n-dmz', name: 'Level 3.5 Industrial DMZ & Proxy', type: 'Node', x: 310, y: 40, w: 220, h: 70 },
        { id: 'n-ot', name: 'Level 2/3 OT SCADA & Historian', type: 'Device', x: 580, y: 40, w: 220, h: 70 },
        { id: 'n-plc', name: 'Level 0/1 PLC & Substation Fieldbus', type: 'Device', x: 580, y: 150, w: 220, h: 70 },
      ],
      relationships: [
        { id: 'r-p1', type: 'Flow', sourceId: 'n-it', targetId: 'n-dmz', name: 'TLS/443 mTLS Only (SMB/WMI Blocked)' },
        { id: 'r-p2', type: 'Flow', sourceId: 'n-dmz', targetId: 'n-ot', name: 'OPC-UA mTLS Conduit' },
        { id: 'r-p3', type: 'Serving', sourceId: 'n-ot', targetId: 'n-plc', name: 'IEC-104 / Modbus Signed Control' },
      ],
    };
  }
  if (id === 'togaf_sabsa_enterprise') {
    return {
      modelId: 'aegiscore-togaf10-sabsa-enterprise',
      modelName: 'AegisCore TOGAF 10 ADM & SABSA Enterprise Sovereign Security Architecture',
      documentation:
        'Full TOGAF 10 ADM (Phases A through H) mapped to SABSA contextual-to-component security layers, RBAC/ABAC/PAM, Open-Source HSM (NetHSM / CrypTech), and EU Sovereign Data Centers.',
      viewName: 'TOGAF 10 ADM & SABSA Sovereign Security Viewpoint',
      nodes: [
        { id: 't-ab', name: 'TOGAF A-B: Vision & Business (NIS2/DORA/LPM)', type: 'BusinessActor', x: 30, y: 30, w: 230, h: 70 },
        { id: 't-c', name: 'TOGAF C: Data & Info (RBAC/ABAC/PAM + ML-DSA-65)', type: 'ApplicationComponent', x: 300, y: 30, w: 250, h: 70 },
        { id: 't-d', name: 'TOGAF D: Technology (Open-Source HSM (NetHSM / CrypTech) & EU Sovereign DCs)', type: 'Node', x: 590, y: 30, w: 260, h: 70 },
        { id: 't-gh', name: 'TOGAF G-H: Governance, Zeroization & WORM Audit', type: 'Artifact', x: 300, y: 145, w: 260, h: 70 },
      ],
      relationships: [
        { id: 'rt-1', type: 'Triggering', sourceId: 't-ab', targetId: 't-c', name: 'Risk Mandates -> Policy Engine' },
        { id: 'rt-2', type: 'Serving', sourceId: 't-c', targetId: 't-d', name: 'PKCS#11 v3.0 & SPIFFE SVIDs' },
        { id: 'rt-3', type: 'Flow', sourceId: 't-d', targetId: 't-gh', name: 'SHA-256 Custody & Zeroization Proofs' },
        { id: 'rt-4', type: 'Triggering', sourceId: 't-gh', targetId: 't-ab', name: 'Continuous Architecture Change Mgmt' },
      ],
    };
  }
  if (id === 'hsm7_mldsa_zeroization') {
    return {
      modelId: 'aegiscore-oss-hsm-mldsa65-zeroization',
      modelName: 'AegisCore Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11, ML-DSA-65 Chain & Partition Zeroization',
      documentation:
        '4-node EU sovereign Open-Source HSM (Nitrokey NetHSM / CrypTech) HA cluster executing NIST FIPS 204 ML-DSA-65 signing chains and FIPS 140-3 Level 3 / NIST SP 800-88 partition zeroization.',
      viewName: 'Open-Source HSM (NetHSM / CrypTech) ML-DSA-65 & Zeroization Mesh',
      nodes: [
        { id: 'h-root', name: 'Tier 1-2: Offline ML-DSA-87 Root & ML-DSA-65 CA', type: 'Artifact', x: 30, y: 35, w: 240, h: 70 },
        { id: 'h-pkcs', name: 'PKCS#11 v3.0 & NTLS mTLS Quorum Mesh', type: 'ApplicationService', x: 310, y: 35, w: 230, h: 70 },
        { id: 'h-cluster', name: '4-Node Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Cluster (FIPS 140-3 L3)', type: 'Device', x: 580, y: 35, w: 260, h: 70 },
        { id: 'h-zero', name: 'Tamper Mesh & NIST SP 800-88 Zeroization Auditor', type: 'TechnologyFunction', x: 580, y: 145, w: 260, h: 70 },
      ],
      relationships: [
        { id: 'rh-1', type: 'Serving', sourceId: 'h-root', targetId: 'h-pkcs', name: 'FIPS 204 X.509 Chain (OID .3.18/.3.19)' },
        { id: 'rh-2', type: 'Flow', sourceId: 'h-pkcs', targetId: 'h-cluster', name: 'CKM_ML_DSA_KEY_PAIR_GEN' },
        { id: 'rh-3', type: 'Triggering', sourceId: 'h-cluster', targetId: 'h-zero', name: 'Sub-15ms Tamper / Decommission Purge' },
      ],
    };
  }
  return {
    modelId: 'aegiscore-ransomware-soar-sequence',
    modelName: 'AegisCore Autonomous Ransomware Containment Sequence',
    documentation: 'Sub-1.2s end-to-end automated containment across multi-OS firewalls, VXLAN/GENEVE, and BGP RTBH.',
    viewName: 'Autonomous Ransomware Containment Sequence',
    nodes: [
      { id: 'n-detect', name: 'Zero-Trust EDR & D3 Geo-IP Signal (t=0.0s)', type: 'TechnologyFunction', x: 30, y: 40, w: 210, h: 70 },
      { id: 'n-sim', name: 'Blast-Radius Impact Forecast (t=0.2s)', type: 'ApplicationService', x: 270, y: 40, w: 200, h: 70 },
      { id: 'n-iso', name: 'Multi-OS Firewall & VTEP Quarantine (t=0.5s)', type: 'SystemSoftware', x: 500, y: 40, w: 220, h: 70 },
      { id: 'n-seal', name: 'SHA-256 Custody & Clean-Room Verify (t=1.1s)', type: 'Artifact', x: 750, y: 40, w: 220, h: 70 },
    ],
    relationships: [
      { id: 'r-s1', type: 'Triggering', sourceId: 'n-detect', targetId: 'n-sim', name: 'High-Confidence Ransomware IOC' },
      { id: 'r-s2', type: 'Triggering', sourceId: 'n-sim', targetId: 'n-iso', name: 'Zero-Collateral Approved Plan' },
      { id: 'r-s3', type: 'Flow', sourceId: 'n-iso', targetId: 'n-seal', name: 'Signed Containment Receipt' },
    ],
  };
}

export const LandingArchitectureDiagramsShowcase: React.FC<
  LandingArchitectureDiagramsShowcaseProps
> = ({ onLaunchApp }) => {
  const [activeDiagram, setActiveDiagram] = useState<DiagramId>('togaf_sabsa_enterprise');
  const [canaryWave, setCanaryWave] = useState<CanaryWaveMode>('wave3');
  const [fabricMode, setFabricMode] = useState<FabricMode>('dual');
  const [purduePosture, setPurduePosture] = useState<PurduePosture>('enforcing');
  const [soarPhase, setSoarPhase] = useState<SoarPhaseId>('isolate');
  const [togafStage, setTogafStage] = useState<TogafStageId>('tech_d');
  const [hsmPosture, setHsmPosture] = useState<HsmPostureId>('synced');

  const activeSvgRef = useRef<SVGSVGElement | null>(null);

  const meta = useMemo(
    () => DIAGRAM_CATALOG.find((d) => d.id === activeDiagram) ?? DIAGRAM_CATALOG[0],
    [activeDiagram]
  );

  return (
    <section
      id="architecture-diagrams"
      className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-b border-slate-800/80 space-y-8"
    >
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="max-w-3xl space-y-2.5">
          <div className="text-xs font-mono text-cyan-400 font-semibold">
            Interactive Engineering Blueprints · TOGAF 10 ADM · SABSA · ArchiMate 3.2 XML &amp; Vector SVG
          </div>
          <h2
            className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
            style={{ textWrap: 'balance' }}
          >
            TOGAF 10 Enterprise &amp; Sovereign Reference Architectures: Firewalls, HSM-7, ML-DSA-65, and OT Zero Trust
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Explore six interactive engineering blueprints directly on the platform overview—inspect TOGAF 10 ADM &amp; SABSA layers, Open-Source HSM (Nitrokey NetHSM / CrypTech) ML-DSA-65 signing chains and zeroization drills, 15,000+ firewall canary waves, VXLAN/GENEVE fabrics, and Purdue OT containment, then export as standalone SVG or ArchiMate XML.
          </p>
        </div>

        <button
          type="button"
          onClick={() => onLaunchApp('architecture')}
          className="px-4 py-2.5 text-xs font-semibold text-slate-100 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Layers className="w-4 h-4 text-cyan-400" />
          <span>Open Full TOGAF &amp; Architecture Lab</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* 6-Diagram Selector Bar */}
      <div
        role="tablist"
        aria-label="Interactive architecture diagrams"
        className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5"
      >
        {DIAGRAM_CATALOG.map((item) => {
          const isSelected = activeDiagram === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={isSelected}
              onClick={() => setActiveDiagram(item.id)}
              className={`text-left rounded-xl p-3.5 border transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-slate-900 border-cyan-500/70 text-slate-100 shadow-sm'
                  : 'bg-slate-900/45 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                <span className={isSelected ? 'text-cyan-400 font-bold' : 'text-slate-500'}>
                  Diagram {item.num}
                </span>
                {isSelected && <span className="text-emerald-400 font-semibold">Active</span>}
              </div>
              <div className="text-xs sm:text-sm font-semibold mt-1 leading-snug">
                {item.shortLabel}
              </div>
            </button>
          );
        })}
      </div>

      {/* Main Interactive Diagram Canvas Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 lg:p-6 space-y-5">
        {/* Diagram Toolbar: Title + Interactive Controls + Export Buttons */}
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1 max-w-3xl">
            <h3 className="text-base sm:text-lg font-bold text-slate-100 leading-snug">
              {meta.num}. {meta.title}
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">{meta.subtitle}</p>
            <div className="text-[11px] font-mono text-cyan-300/90 pt-0.5">{meta.standards}</div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <DiagramExportButtons
              svgRef={activeSvgRef}
              filenameBase={`aegiscore_${activeDiagram}`}
              svgTitle={meta.title}
              getArchimateModel={() => buildArchimateForDiagram(activeDiagram)}
            />
            <button
              type="button"
              onClick={() => onLaunchApp(meta.launchTab)}
              className="px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <span>{meta.launchLabel}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Diagram-Specific Interactive Scenario Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          {activeDiagram === 'hyperscale_fleet' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-400 mr-1">Canary Rollout Stage:</span>
              {(
                [
                  { id: 'wave1', label: 'Wave 1 · 1% Canary (150 nodes)' },
                  { id: 'wave2', label: 'Wave 2 · 10% Regional (1,500 nodes)' },
                  { id: 'wave3', label: 'Wave 3 · 100% Global (15,000+ nodes)' },
                ] as const
              ).map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => setCanaryWave(w.id)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
                    canaryWave === w.id
                      ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {w.label}
                </button>
              ))}
            </div>
          )}

          {activeDiagram === 'vxlan_geneve_fabric' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-400 mr-1">Overlay Inspection Mode:</span>
              {(
                [
                  { id: 'dual', label: 'Dual-Fabric Coexistence (VXLAN + GENEVE)' },
                  { id: 'vxlan', label: 'VXLAN EVPN Only (UDP/4789)' },
                  { id: 'geneve', label: 'GENEVE Zero-Trust TLV (UDP/6081)' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setFabricMode(m.id)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
                    fabricMode === m.id
                      ? m.id === 'geneve'
                        ? 'bg-violet-950/80 border-violet-500/70 text-violet-200'
                        : 'bg-cyan-950/80 border-cyan-500/70 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          )}

          {activeDiagram === 'purdue_zt_microseg' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-400 mr-1">Security Posture Simulation:</span>
              <button
                type="button"
                onClick={() => setPurduePosture('enforcing')}
                className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap inline-flex items-center gap-1.5 ${
                  purduePosture === 'enforcing'
                    ? 'bg-emerald-950/80 border-emerald-500/70 text-emerald-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Normal Zero-Trust Enforcing
              </button>
              <button
                type="button"
                onClick={() => setPurduePosture('lockdown')}
                className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap inline-flex items-center gap-1.5 ${
                  purduePosture === 'lockdown'
                    ? 'bg-rose-950/80 border-rose-500/70 text-rose-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                Ransomware Containment Lockdown
              </button>
            </div>
          )}

          {activeDiagram === 'ransomware_soar_sequence' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-400 mr-1">Inspect Sequence Phase:</span>
              {(
                [
                  { id: 'detect', label: 't=0.0s Detect' },
                  { id: 'forecast', label: 't=0.2s Blast-Radius Forecast' },
                  { id: 'isolate', label: 't=0.5s Multi-OS Kernel Isolate' },
                  { id: 'custody', label: 't=1.1s SHA-256 Custody & Recovery' },
                ] as const
              ).map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setSoarPhase(p.id)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
                    soarPhase === p.id
                      ? 'bg-amber-950/80 border-amber-500/70 text-amber-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
          )}

          {activeDiagram === 'togaf_sabsa_enterprise' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-400 mr-1">Highlight TOGAF 10 ADM Stage:</span>
              {(
                [
                  { id: 'vision_ab', label: 'Phases A–B · Vision & Sovereign Mandates' },
                  { id: 'data_c', label: 'Phase C · RBAC/ABAC/PAM & ML-DSA-65' },
                  { id: 'tech_d', label: 'Phase D · Open-Source HSM (NetHSM / CrypTech) & EU Sovereign DCs' },
                  { id: 'gov_gh', label: 'Phases G–H · Zeroization & Continuous Audit' },
                ] as const
              ).map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setTogafStage(s.id)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
                    togafStage === s.id
                      ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>
          )}

          {activeDiagram === 'hsm7_mldsa_zeroization' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-mono text-slate-400 mr-1">Simulate HSM-7 Cluster State:</span>
              {(
                [
                  { id: 'synced', label: 'HA Synced (4/4 Quorum · Emerald Ring)' },
                  { id: 'mldsa_sign', label: 'ML-DSA-65 Signing Ceremony (Cyan Ring)' },
                  { id: 'zeroize_drill', label: 'FIPS 140-3 Partition Zeroization (Crimson Ring)' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setHsmPosture(m.id)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
                    hsmPosture === m.id
                      ? m.id === 'zeroize_drill'
                        ? 'bg-rose-950/80 border-rose-500/70 text-rose-200'
                        : m.id === 'mldsa_sign'
                        ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-200'
                        : 'bg-emerald-950/80 border-emerald-500/70 text-emerald-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* SVG Architectural Blueprint Viewport */}
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 overflow-x-auto">
          {/* DIAGRAM 01: +15,000 MULTI-TENANT HYPERSCALE FIREWALL FLEET */}
          {activeDiagram === 'hyperscale_fleet' && (
            <svg
              ref={activeSvgRef}
              viewBox="0 0 1040 340"
              className="w-full min-w-[760px] h-[320px] block select-none"
              role="img"
              aria-label="Architecture diagram of 15,000+ multi-tenant hyperscale firewall fleet and 3-wave canary control plane"
            >
              <defs>
                <marker id="ld-arr-cyan" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#22d3ee" />
                </marker>
                <marker id="ld-arr-emerald" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#34d399" />
                </marker>
                <marker id="ld-arr-indigo" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#818cf8" />
                </marker>
              </defs>

              {/* Column 1: Sovereign Multi-Tenant Enclaves */}
              <rect x="14" y="14" width="224" height="312" rx="10" fill="#0b1222" stroke="#1e293b" />
              <text x="28" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#818cf8">
                1. MULTI-TENANT VRF / VNI PLANE
              </text>
              {[
                { code: 'OIV-GRID', vrf: 'VRF-1010 · VNI 10100', reg: 'NIS2 / LPM', y: 50 },
                { code: 'FIN-DORA', vrf: 'VRF-2020 · VNI 20200', reg: 'DORA / PCI 4.0', y: 94 },
                { code: 'TEL-5G', vrf: 'VRF-3030 · VNI 30300', reg: 'ETSI 5G Core', y: 138 },
                { code: 'DEF-SEC', vrf: 'VRF-4040 · VNI 40400', reg: 'NATO / ML-KEM', y: 182 },
                { code: 'BIO-HDS', vrf: 'VRF-5050 · VNI 50500', reg: 'HDS / HIPAA', y: 226 },
                { code: 'PORT-OT', vrf: 'VRF-6060 · VNI 60600', reg: 'IEC 62443 OT', y: 270 },
              ].map((ten) => (
                <g key={ten.code}>
                  <rect x="26" y={ten.y} width="200" height="36" rx="6" fill="#0f172a" stroke="#312e81" />
                  <text x="36" y={ten.y + 15} fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e0e7ff">
                    {ten.code}
                  </text>
                  <text x="145" y={ten.y + 15} fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    {ten.reg}
                  </text>
                  <text x="36" y={ten.y + 29} fontSize="9" fontFamily="monospace" fill="#38bdf8">
                    {ten.vrf}
                  </text>
                </g>
              ))}

              {/* Connector 1 -> 2 */}
              <line x1="238" y1="170" x2="274" y2="170" stroke="#818cf8" strokeWidth="2.2" markerEnd="url(#ld-arr-indigo)" />

              {/* Column 2: Federated Policy Compiler & SPIFFE Control Plane */}
              <rect x="278" y="14" width="218" height="312" rx="10" fill="#0b1526" stroke="#1e3a5f" />
              <text x="292" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#22d3ee">
                2. CONTROL &amp; COMPILER PLANE
              </text>

              <rect x="292" y="54" width="190" height="68" rx="7" fill="#0f172a" stroke="#0891b2" />
              <text x="304" y="74" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                Multi-OS Rule Synthesizer
              </text>
              <text x="304" y="90" fontSize="9.2" fontFamily="monospace" fill="#94a3b8">
                Compiles PF · ipfw · nftables
              </text>
              <text x="304" y="105" fontSize="9.2" fontFamily="monospace" fill="#22d3ee">
                NSX-T JSON · Cilium YAML
              </text>

              <rect x="292" y="138" width="190" height="72" rx="7" fill="#0f172a" stroke="#0284c7" />
              <text x="304" y="158" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                SPIFFE / SPIRE mTLS Bus
              </text>
              <text x="304" y="174" fontSize="9.2" fontFamily="monospace" fill="#94a3b8">
                Per-Tenant SVID Trust Domain
              </text>
              <text x="304" y="190" fontSize="9.2" fontFamily="monospace" fill="#34d399">
                ML-KEM-768 gRPC Streaming
              </text>

              <rect x="292" y="226" width="190" height="80" rx="7" fill="#0f172a" stroke="#475569" />
              <text x="304" y="246" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                Drift &amp; Rollback Verifier
              </text>
              <text x="304" y="262" fontSize="9.2" fontFamily="monospace" fill="#94a3b8">
                SHA-256 Kernel Hash Audit
              </text>
              <text x="304" y="278" fontSize="9.2" fontFamily="monospace" fill="#fbbf24">
                Auto-Revert if Loss &gt; 0.05%
              </text>
              <text x="304" y="294" fontSize="9" fontFamily="monospace" fill="#64748b">
                Zero-Reload Atomic Tables
              </text>

              {/* Connector 2 -> 3 */}
              <line x1="496" y1="170" x2="530" y2="170" stroke="#22d3ee" strokeWidth="2.2" markerEnd="url(#ld-arr-cyan)" />

              {/* Column 3: 3-Wave Canary Rollout Engine */}
              <rect x="534" y="14" width="212" height="312" rx="10" fill="#0b1526" stroke="#1e293b" />
              <text x="548" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#34d399">
                3. 3-WAVE CANARY ROLLOUT
              </text>

              {[
                {
                  id: 'wave1' as const,
                  label: 'Wave 1 · 1% Canary',
                  nodes: '150 Edge Nodes',
                  detail: 'Synthetic latency & drop check',
                  y: 56,
                  active: true,
                },
                {
                  id: 'wave2' as const,
                  label: 'Wave 2 · 10% Regional',
                  nodes: '1,500 Multi-Region',
                  detail: 'EU-West · US-East · APAC quorum',
                  y: 146,
                  active: canaryWave === 'wave2' || canaryWave === 'wave3',
                },
                {
                  id: 'wave3' as const,
                  label: 'Wave 3 · 100% Fleet',
                  nodes: '15,000+ Active Firewalls',
                  detail: 'Global convergence < 1.2s SLA',
                  y: 236,
                  active: canaryWave === 'wave3',
                },
              ].map((wave, idx) => (
                <g key={wave.id}>
                  <rect
                    x="548"
                    y={wave.y}
                    width="184"
                    height="72"
                    rx="7"
                    fill={wave.active ? '#064e3b' : '#0f172a'}
                    stroke={wave.active ? '#34d399' : '#334155'}
                    strokeWidth={wave.active ? 1.8 : 1}
                  />
                  <text x="560" y={wave.y + 20} fontSize="10.5" fontFamily="monospace" fontWeight="700" fill={wave.active ? '#ecfdf5' : '#94a3b8'}>
                    {wave.label}
                  </text>
                  <text x="560" y={wave.y + 38} fontSize="10" fontFamily="monospace" fontWeight="700" fill={wave.active ? '#34d399' : '#64748b'}>
                    {wave.nodes}
                  </text>
                  <text x="560" y={wave.y + 56} fontSize="8.8" fontFamily="monospace" fill={wave.active ? '#a7f3d0' : '#475569'}>
                    {wave.detail}
                  </text>
                  {idx < 2 && (
                    <line
                      x1="640"
                      y1={wave.y + 72}
                      x2="640"
                      y2={wave.y + 88}
                      stroke={wave.active ? '#34d399' : '#334155'}
                      strokeWidth="1.8"
                      markerEnd={wave.active ? 'url(#ld-arr-emerald)' : undefined}
                    />
                  )}
                </g>
              ))}

              {/* Connector 3 -> 4 */}
              <line x1="746" y1="170" x2="780" y2="170" stroke="#34d399" strokeWidth="2.2" markerEnd="url(#ld-arr-emerald)" />

              {/* Column 4: Heterogeneous Kernel Data Planes */}
              <rect x="784" y="14" width="242" height="312" rx="10" fill="#0b1222" stroke="#1e293b" />
              <text x="798" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                4. KERNEL DATA PLANES (6 REGIONS)
              </text>
              {[
                { name: 'Linux 6.12 eBPF / XDP', share: '3,300+ nodes · 42.8 Mpps', color: '#22d3ee', y: 54 },
                { name: 'OpenBSD 7.8 PF + CARP', share: '2,700+ nodes · <3ms HA', color: '#34d399', y: 118 },
                { name: 'Cilium 1.17 / Tetragon K8s', share: '2,100+ nodes · GENEVE', color: '#a78bfa', y: 182 },
                { name: 'NSX-T · FreeBSD · SNS · PAN', share: '6,900+ nodes · VXLAN/L3', color: '#fbbf24', y: 246 },
              ].map((dp) => (
                <g key={dp.name}>
                  <rect x="798" y={dp.y} width="214" height="52" rx="6" fill="#0f172a" stroke="#334155" />
                  <text x="810" y={dp.y + 21} fontSize="10.2" fontFamily="monospace" fontWeight="700" fill={dp.color}>
                    {dp.name}
                  </text>
                  <text x="810" y={dp.y + 39} fontSize="9.2" fontFamily="monospace" fill="#cbd5e1">
                    {dp.share}
                  </text>
                </g>
              ))}
            </svg>
          )}

          {/* DIAGRAM 02: VXLAN & GENEVE SPINE-LEAF OVERLAY FABRIC */}
          {activeDiagram === 'vxlan_geneve_fabric' && (
            <svg
              ref={activeSvgRef}
              viewBox="0 0 1040 340"
              className="w-full min-w-[760px] h-[320px] block select-none"
              role="img"
              aria-label="Architecture diagram of multi-tenant VXLAN RFC 7348 and GENEVE RFC 8926 spine-leaf overlay fabric"
            >
              <defs>
                <marker id="vg-arr-cyan" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#22d3ee" />
                </marker>
                <marker id="vg-arr-violet" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#a78bfa" />
                </marker>
                <marker id="vg-arr-rose" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#fb7185" />
                </marker>
              </defs>

              {/* Top Layer: Underlay ECMP Spine & BGP EVPN Route Reflectors */}
              <rect x="20" y="14" width="1000" height="82" rx="10" fill="#0b1324" stroke="#1e293b" />
              <text x="36" y="34" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#94a3b8">
                UNDERLAY L3 CLOS SPINE &amp; BGP EVPN CONTROL PLANE (ECMP 5-TUPLE HASHING · 100GbE / 400GbE)
              </text>
              {[
                { label: 'Spine-01 · BGP EVPN RR', sub: 'AS65001 · Type-2/Type-5 Routes', x: 36 },
                { label: 'Spine-02 · BGP EVPN RR', sub: 'AS65001 · Anycast VTEP ECMP', x: 376 },
                { label: 'Geo-IP Edge Peering', sub: 'D3 Origin Telemetry · RPKI ROV', x: 716 },
              ].map((sp) => (
                <g key={sp.label}>
                  <rect x={sp.x} y="44" width="286" height="40" rx="6" fill="#0f172a" stroke="#334155" />
                  <text x={sp.x + 12} y="61" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                    {sp.label}
                  </text>
                  <text x={sp.x + 12} y="76" fontSize="9" fontFamily="monospace" fill="#38bdf8">
                    {sp.sub}
                  </text>
                </g>
              ))}

              {/* Spine-to-Leaf Tunnel Links */}
              {/* VXLAN links */}
              <line
                x1="180"
                y1="96"
                x2="180"
                y2="136"
                stroke={fabricMode === 'geneve' ? '#334155' : '#22d3ee'}
                strokeWidth={fabricMode === 'geneve' ? 1.2 : 2.5}
                markerEnd={fabricMode === 'geneve' ? undefined : 'url(#vg-arr-cyan)'}
              />
              <line
                x1="460"
                y1="96"
                x2="260"
                y2="136"
                stroke={fabricMode === 'geneve' ? '#334155' : '#22d3ee'}
                strokeWidth={fabricMode === 'geneve' ? 1.2 : 2}
                strokeDasharray="6 3"
              />
              {/* GENEVE links */}
              <line
                x1="540"
                y1="96"
                x2="540"
                y2="136"
                stroke={fabricMode === 'vxlan' ? '#334155' : '#a78bfa'}
                strokeWidth={fabricMode === 'vxlan' ? 1.2 : 2.5}
                strokeDasharray="9 4"
                markerEnd={fabricMode === 'vxlan' ? undefined : 'url(#vg-arr-violet)'}
              />
              <line
                x1="840"
                y1="96"
                x2="860"
                y2="136"
                stroke="#fb7185"
                strokeWidth="2.2"
                strokeDasharray="4 3"
                markerEnd="url(#vg-arr-rose)"
              />

              {/* Middle Layer: VXLAN Leaf, GENEVE TEP, and Decap Inspection Firewall */}
              {/* VXLAN Leaf */}
              <rect
                x="20"
                y="140"
                width="310"
                height="94"
                rx="9"
                fill={fabricMode === 'geneve' ? '#0b1222' : '#082f49'}
                stroke={fabricMode === 'geneve' ? '#334155' : '#22d3ee'}
                strokeWidth={fabricMode === 'geneve' ? 1 : 2}
              />
              <text x="34" y="162" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#22d3ee">
                VXLAN VTEP Leaf (RFC 7348)
              </text>
              <text x="34" y="180" fontSize="9.5" fontFamily="monospace" fill="#e2e8f0">
                UDP/4789 · Fixed +50B Overhead (MTU 1450B)
              </text>
              <text x="34" y="196" fontSize="9.2" fontFamily="monospace" fill="#94a3b8">
                Flags 0x08 (I-Bit=1) · 24-bit VNI (16.7M)
              </text>
              <text x="34" y="216" fontSize="9.2" fontFamily="monospace" fill="#67e8f9">
                Hardware ASIC Offload · EVPN Type-2/5 Sync
              </text>

              {/* GENEVE TEP */}
              <rect
                x="355"
                y="140"
                width="330"
                height="94"
                rx="9"
                fill={fabricMode === 'vxlan' ? '#0b1222' : '#2e1065'}
                stroke={fabricMode === 'vxlan' ? '#334155' : '#a78bfa'}
                strokeWidth={fabricMode === 'vxlan' ? 1 : 2}
              />
              <text x="370" y="162" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#c4b5fd">
                GENEVE TEP &amp; TLV Parser (RFC 8926)
              </text>
              <text x="370" y="180" fontSize="9.5" fontFamily="monospace" fill="#e2e8f0">
                UDP/6081 · 50B Base + 0–252B Variable TLVs
              </text>
              <text x="370" y="196" fontSize="9.2" fontFamily="monospace" fill="#d8b4fe">
                TLV 0x0102 SGT · 0x0108 SPIFFE · 0x0129 Zone
              </text>
              <text x="370" y="216" fontSize="9.2" fontFamily="monospace" fill="#f0abfc">
                Mandatory C-Bit Critical Option Enforcement
              </text>

              {/* Firewall Decapsulation Engine */}
              <rect
                x="710"
                y="140"
                width="310"
                height="94"
                rx="9"
                fill="#1f1224"
                stroke="#fb7185"
                strokeWidth="1.8"
              />
              <text x="724" y="162" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#fda4af">
                AegisCore Overlay Firewall Engine
              </text>
              <text x="724" y="180" fontSize="9.5" fontFamily="monospace" fill="#e2e8f0">
                Strips VXLAN/GENEVE · Verifies VNI ↔ VRF
              </text>
              <text x="724" y="196" fontSize="9.2" fontFamily="monospace" fill="#fecdd3">
                Drops Spoofed VTEPs &amp; Hostile Geo-IP ASNs
              </text>
              <text x="724" y="216" fontSize="9.2" fontFamily="monospace" fill="#34d399">
                Zero Cross-Tenant Lateral Leakage
              </text>

              {/* Inter-fabric horizontal arrows */}
              <line x1="330" y1="186" x2="352" y2="186" stroke="#64748b" strokeWidth="1.5" strokeDasharray="3 3" />
              <line x1="685" y1="186" x2="706" y2="186" stroke="#a78bfa" strokeWidth="2" markerEnd="url(#vg-arr-violet)" />

              {/* Bottom Layer: Isolated Tenant Subnets */}
              {[
                { title: 'Tenant OIV-GRID · VNI 10100', sub: 'OT Subnets · IEC-104 / Modbus L2', color: '#22d3ee', x: 20 },
                { title: 'Tenant FIN-DORA · VNI 20200', sub: 'Clearing DMZ · NSX-T GENEVE SGT', color: '#a78bfa', x: 355 },
                { title: 'Tenant DEF-SEC · VNI 40400', sub: 'Air-Gapped VRF · ML-KEM-1024', color: '#34d399', x: 690 },
              ].map((t) => (
                <g key={t.title}>
                  <line x1={t.x + 150} y1="234" x2={t.x + 150} y2="262" stroke={t.color} strokeWidth="1.8" />
                  <rect x={t.x} y="264" width="330" height="58" rx="8" fill="#0f172a" stroke={t.color} />
                  <text x={t.x + 14} y="286" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill={t.color}>
                    {t.title}
                  </text>
                  <text x={t.x + 14} y="306" fontSize="9.5" fontFamily="monospace" fill="#cbd5e1">
                    {t.sub}
                  </text>
                </g>
              ))}
            </svg>
          )}

          {/* DIAGRAM 03: PURDUE L0-L5 ZERO TRUST IT <-> DMZ <-> OT MICROSEGMENTATION */}
          {activeDiagram === 'purdue_zt_microseg' && (
            <svg
              ref={activeSvgRef}
              viewBox="0 0 1040 340"
              className="w-full min-w-[760px] h-[320px] block select-none"
              role="img"
              aria-label="Purdue Model Level 0 to Level 5 Zero Trust IT Campus, DMZ, and OT SCADA microsegmentation architecture diagram"
            >
              <defs>
                <marker id="pz-arr-green" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#34d399" />
                </marker>
                <marker id="pz-arr-red" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#fb7185" />
                </marker>
              </defs>

              {/* Level 4/5: IT Campus */}
              <rect x="20" y="20" width="228" height="300" rx="10" fill="#0c172a" stroke="#38bdf8" strokeWidth="1.5" />
              <text x="34" y="44" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#38bdf8">
                LEVEL 4/5 · IT CAMPUS
              </text>
              <text x="34" y="60" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                10.10.0.0/16 · Corp Endpoints
              </text>
              <rect x="34" y="76" width="200" height="66" rx="7" fill="#0f172a" stroke="#1e3a5f" />
              <text x="44" y="96" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                Zero Trust Agents (SPIFFE)
              </text>
              <text x="44" y="113" fontSize="9" fontFamily="monospace" fill="#34d399">
                TPM 2.0 Attested · SVID 15m TTL
              </text>
              <text x="44" y="129" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                Posture Score ≥ 92 Required
              </text>
              <rect x="34" y="156" width="200" height="64" rx="7" fill="#0f172a" stroke="#1e293b" />
              <text x="44" y="176" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#cbd5e1">
                ERP / AD / Wi-Fi VLAN
              </text>
              <text x="44" y="193" fontSize="9" fontFamily="monospace" fill="#fb7185">
                SMB/445 · WMI/135 · RDP/3389
              </text>
              <text x="44" y="209" fontSize="9" fontFamily="monospace" fill="#f43f5e">
                Explicitly Blocked East-West
              </text>
              <rect x="34" y="234" width="200" height="70" rx="7" fill="#172554" stroke="#3b82f6" />
              <text x="44" y="254" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#bfdbfe">
                Rule ZTM-09 / ZTM-10
              </text>
              <text x="44" y="271" fontSize="9" fontFamily="monospace" fill="#93c5fd">
                Guest/Wi-Fi Lateral Drop
              </text>
              <text x="44" y="288" fontSize="9" fontFamily="monospace" fill="#cbd5e1">
                DNS/IAM Allowlist Only
              </text>

              {/* Level 3.5: Industrial DMZ */}
              <rect x="312" y="20" width="246" height="300" rx="10" fill="#17142b" stroke="#a78bfa" strokeWidth="1.6" />
              <text x="326" y="44" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#c4b5fd">
                LEVEL 3.5 · INDUSTRIAL DMZ
              </text>
              <text x="326" y="60" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                172.20.35.0/24 · Inspection Airlock
              </text>
              <rect x="326" y="76" width="218" height="74" rx="7" fill="#0f172a" stroke="#7c3aed" />
              <text x="338" y="96" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#ede9fe">
                WALLIX / CyberArk Bastion
              </text>
              <text x="338" y="113" fontSize="9" fontFamily="monospace" fill="#c4b5fd">
                Session Recording · 2-Person PAM
              </text>
              <text x="338" y="130" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                Zero Direct IT → OT Routing
              </text>

              <rect x="326" y="164" width="218" height="68" rx="7" fill="#0f172a" stroke="#475569" />
              <text x="338" y="184" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                PQC Optical Data Diode
              </text>
              <text x="338" y="201" fontSize="9" fontFamily="monospace" fill="#22d3ee">
                One-Way Historian Replication
              </text>
              <text x="338" y="217" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                ML-KEM-768 + CDR File Sanitizer
              </text>

              <rect
                x="326"
                y="244"
                width="218"
                height="60"
                rx="7"
                fill={purduePosture === 'lockdown' ? '#4c0519' : '#064e3b'}
                stroke={purduePosture === 'lockdown' ? '#fb7185' : '#34d399'}
                strokeWidth="1.6"
              />
              <text
                x="338"
                y="266"
                fontSize="10"
                fontFamily="monospace"
                fontWeight="700"
                fill={purduePosture === 'lockdown' ? '#fda4af' : '#6ee7b7'}
              >
                {purduePosture === 'lockdown'
                  ? 'LOCKDOWN: ALL CONDUITS SEALED'
                  : 'CONDUIT STATE: ENFORCING'}
              </text>
              <text x="338" y="286" fontSize="9" fontFamily="monospace" fill="#e2e8f0">
                {purduePosture === 'lockdown'
                  ? 'IT ↔ DMZ ↔ OT Air-Gap Active'
                  : 'TLS/443 + OPC-UA mTLS Verified'}
              </text>

              {/* Level 2/3: OT SCADA & Historian */}
              <rect x="622" y="20" width="194" height="300" rx="10" fill="#1c1512" stroke="#f59e0b" strokeWidth="1.5" />
              <text x="634" y="44" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#fbbf24">
                L2/L3 · OT SCADA
              </text>
              <text x="634" y="60" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                10.88.20.0/24 · IEC 62443
              </text>
              <rect x="634" y="76" width="170" height="96" rx="7" fill="#0f172a" stroke="#b45309" />
              <text x="644" y="98" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#fef3c7">
                HMI &amp; Historian Nodes
              </text>
              <text x="644" y="116" fontSize="9" fontFamily="monospace" fill="#fbbf24">
                Nozomi Guardian DPI
              </text>
              <text x="644" y="133" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                OPC-UA · IEC-104/2404
              </text>
              <text x="644" y="151" fontSize="9" fontFamily="monospace" fill="#34d399">
                Allowlist-Only Egress
              </text>
              <rect x="634" y="188" width="170" height="116" rx="7" fill="#0f172a" stroke="#78350f" />
              <text x="644" y="210" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#fde68a">
                Rules ZTM-01 / ZTM-02
              </text>
              <text x="644" y="228" fontSize="9" fontFamily="monospace" fill="#fca5a5">
                DENY IT→OT Modbus/502
              </text>
              <text x="644" y="246" fontSize="9" fontFamily="monospace" fill="#fca5a5">
                DENY Unauth DNP3/20000
              </text>
              <text x="644" y="264" fontSize="9" fontFamily="monospace" fill="#fca5a5">
                DENY S7comm/102 Write
              </text>
              <text x="644" y="286" fontSize="8.8" fontFamily="monospace" fill="#64748b">
                0-Trust Hardware Boundary
              </text>

              {/* Level 0/1: PLCs & Substation Fieldbus */}
              <rect x="844" y="20" width="176" height="300" rx="10" fill="#1f1116" stroke="#f43f5e" strokeWidth="1.5" />
              <text x="856" y="44" fontSize="11" fontFamily="monospace" fontWeight="700" fill="#fda4af">
                L0/L1 · FIELD PLC
              </text>
              <text x="856" y="60" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                10.88.10.0/24 · Safety
              </text>
              {[
                { name: 'Substation RTUs', proto: 'IEC 61850 GOOSE', y: 78 },
                { name: 'Turbine PLCs', proto: 'Modbus TCP Signed', y: 152 },
                { name: 'Safety SIS Bus', proto: 'Hardwired Fail-Safe', y: 226 },
              ].map((plc) => (
                <g key={plc.name}>
                  <rect x="856" y={plc.y} width="152" height="60" rx="7" fill="#0f172a" stroke="#9f1239" />
                  <text x="866" y={plc.y + 23} fontSize="10" fontFamily="monospace" fontWeight="700" fill="#ffe4e6">
                    {plc.name}
                  </text>
                  <text x="866" y={plc.y + 42} fontSize="9" fontFamily="monospace" fill="#fda4af">
                    {plc.proto}
                  </text>
                </g>
              ))}

              {/* Conduits between zones */}
              {/* IT -> DMZ */}
              <line
                x1="248"
                y1="112"
                x2="308"
                y2="112"
                stroke={purduePosture === 'lockdown' ? '#fb7185' : '#34d399'}
                strokeWidth="2.4"
                strokeDasharray={purduePosture === 'lockdown' ? '4 4' : undefined}
                markerEnd={purduePosture === 'lockdown' ? 'url(#pz-arr-red)' : 'url(#pz-arr-green)'}
              />
              <text
                x="252"
                y="102"
                fontSize="8.5"
                fontFamily="monospace"
                fontWeight="700"
                fill={purduePosture === 'lockdown' ? '#fb7185' : '#34d399'}
              >
                {purduePosture === 'lockdown' ? 'BLOCKED' : 'mTLS 443'}
              </text>

              {/* Blocked IT -> DMZ lateral SMB/WMI */}
              <line x1="248" y1="190" x2="308" y2="190" stroke="#fb7185" strokeWidth="2" strokeDasharray="3 3" />
              <text x="252" y="180" fontSize="8.5" fontFamily="monospace" fontWeight="700" fill="#fb7185">
                DROP SMB
              </text>

              {/* DMZ -> OT */}
              <line
                x1="558"
                y1="120"
                x2="618"
                y2="120"
                stroke={purduePosture === 'lockdown' ? '#fb7185' : '#34d399'}
                strokeWidth="2.4"
                strokeDasharray={purduePosture === 'lockdown' ? '4 4' : undefined}
                markerEnd={purduePosture === 'lockdown' ? 'url(#pz-arr-red)' : 'url(#pz-arr-green)'}
              />
              <text
                x="562"
                y="110"
                fontSize="8.5"
                fontFamily="monospace"
                fontWeight="700"
                fill={purduePosture === 'lockdown' ? '#fb7185' : '#34d399'}
              >
                {purduePosture === 'lockdown' ? 'SEALED' : 'OPC-UA'}
              </text>

              {/* OT -> PLC */}
              <line x1="816" y1="130" x2="840" y2="130" stroke="#fbbf24" strokeWidth="2.2" />
            </svg>
          )}

          {/* DIAGRAM 04: AUTONOMOUS RANSOMWARE SOAR CONTAINMENT SEQUENCE */}
          {activeDiagram === 'ransomware_soar_sequence' && (
            <svg
              ref={activeSvgRef}
              viewBox="0 0 1040 340"
              className="w-full min-w-[760px] h-[320px] block select-none"
              role="img"
              aria-label="Autonomous ransomware SOAR containment sequence diagram across Zero Trust agents, blast-radius forecast, multi-OS firewalls, and SHA-256 chain of custody"
            >
              <defs>
                <marker id="sr-arr-amber" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#fbbf24" />
                </marker>
                <marker id="sr-arr-cyan" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#22d3ee" />
                </marker>
                <marker id="sr-arr-rose" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#fb7185" />
                </marker>
                <marker id="sr-arr-emerald" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#34d399" />
                </marker>
              </defs>

              {/* Sequence Lifelines Header */}
              {[
                { label: 'Zero Trust Agent / EDR', sub: 'Endpoint & Geo-IP Sensor', x: 30, color: '#fbbf24' },
                { label: 'SOAR Impact Forecaster', sub: 'Blast-Radius Sandbox', x: 280, color: '#22d3ee' },
                { label: 'Multi-OS Firewall Fleet', sub: 'PF · eBPF · NSX-T · VTEP', x: 530, color: '#fb7185' },
                { label: 'Forensic Vault & ANSSI', sub: 'SHA-256 + Clean-Room', x: 780, color: '#34d399' },
              ].map((actor) => (
                <g key={actor.label}>
                  <rect x={actor.x} y="16" width="224" height="48" rx="7" fill="#0f172a" stroke={actor.color} strokeWidth="1.5" />
                  <text x={actor.x + 12} y="36" fontSize="10.2" fontFamily="monospace" fontWeight="700" fill={actor.color}>
                    {actor.label}
                  </text>
                  <text x={actor.x + 12} y="53" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                    {actor.sub}
                  </text>
                  <line
                    x1={actor.x + 112}
                    y1="64"
                    x2={actor.x + 112}
                    y2="324"
                    stroke="#334155"
                    strokeWidth="1.3"
                    strokeDasharray="5 4"
                  />
                </g>
              ))}

              {/* Row 1: t=0.0s Detect */}
              <g opacity={soarPhase === 'detect' ? 1 : 0.65}>
                <rect
                  x="16"
                  y="78"
                  width="1008"
                  height="52"
                  rx="6"
                  fill={soarPhase === 'detect' ? 'rgba(245,158,11,0.12)' : 'transparent'}
                  stroke={soarPhase === 'detect' ? '#f59e0b' : 'transparent'}
                />
                <text x="26" y="102" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#fbbf24">
                  t = 0.0s
                </text>
                <line x1="142" y1="104" x2="386" y2="104" stroke="#fbbf24" strokeWidth="2.4" markerEnd="url(#sr-arr-amber)" />
                <text x="158" y="96" fontSize="9.5" fontFamily="monospace" fontWeight="700" fill="#fef3c7">
                  Mass Encryption + VXLAN VNI Spoof (4.2σ)
                </text>
                <text x="158" y="119" fontSize="8.8" fontFamily="monospace" fill="#cbd5e1">
                  SPIFFE SVID Revoked · Host PID Frozen
                </text>
              </g>

              {/* Row 2: t=0.2s Forecast */}
              <g opacity={soarPhase === 'forecast' ? 1 : 0.65}>
                <rect
                  x="16"
                  y="140"
                  width="1008"
                  height="52"
                  rx="6"
                  fill={soarPhase === 'forecast' ? 'rgba(6,182,212,0.12)' : 'transparent'}
                  stroke={soarPhase === 'forecast' ? '#22d3ee' : 'transparent'}
                />
                <text x="26" y="164" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#22d3ee">
                  t = 0.2s
                </text>
                <line x1="392" y1="166" x2="636" y2="166" stroke="#22d3ee" strokeWidth="2.4" markerEnd="url(#sr-arr-cyan)" />
                <text x="408" y="158" fontSize="9.5" fontFamily="monospace" fontWeight="700" fill="#cffafe">
                  Pre-Flight Collateral Check: 0.0% Service Drop
                </text>
                <text x="408" y="181" fontSize="8.8" fontFamily="monospace" fill="#cbd5e1">
                  Compiles Atomic PF · nftables · NSX-T · BGP RTBH
                </text>
              </g>

              {/* Row 3: t=0.5s Parallel Multi-OS Isolation */}
              <g opacity={soarPhase === 'isolate' ? 1 : 0.65}>
                <rect
                  x="16"
                  y="202"
                  width="1008"
                  height="56"
                  rx="6"
                  fill={soarPhase === 'isolate' ? 'rgba(244,63,94,0.14)' : 'transparent'}
                  stroke={soarPhase === 'isolate' ? '#fb7185' : 'transparent'}
                />
                <text x="26" y="228" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#fb7185">
                  t = 0.5s
                </text>
                <line x1="642" y1="224" x2="886" y2="224" stroke="#fb7185" strokeWidth="2.4" markerEnd="url(#sr-arr-rose)" />
                <text x="546" y="218" fontSize="9.5" fontFamily="monospace" fontWeight="700" fill="#ffe4e6">
                  Parallel Multi-OS Isolation Committed (&lt; 0.6s)
                </text>
                <text x="546" y="244" fontSize="8.8" fontFamily="monospace" fill="#fda4af">
                  pfctl -t &lt;ransomware&gt; · nft drop VNI · BGP 65535:666 Null0
                </text>
              </g>

              {/* Row 4: t=1.1s SHA-256 Custody & Clean-Room Recovery */}
              <g opacity={soarPhase === 'custody' ? 1 : 0.65}>
                <rect
                  x="16"
                  y="266"
                  width="1008"
                  height="52"
                  rx="6"
                  fill={soarPhase === 'custody' ? 'rgba(16,185,129,0.14)' : 'transparent'}
                  stroke={soarPhase === 'custody' ? '#34d399' : 'transparent'}
                />
                <text x="26" y="290" fontSize="10" fontFamily="monospace" fontWeight="700" fill="#34d399">
                  t = 1.1s
                </text>
                <line x1="892" y1="292" x2="148" y2="292" stroke="#34d399" strokeWidth="2.4" markerEnd="url(#sr-arr-emerald)" />
                <text x="340" y="284" fontSize="9.5" fontFamily="monospace" fontWeight="700" fill="#d1fae5">
                  SHA-256 Evidence Sealed (NIS2 24h / DORA) + ANSSI 3-2-1-1-0 Clean-Room Ready
                </text>
                <text x="340" y="307" fontSize="8.8" fontFamily="monospace" fill="#a7f3d0">
                  Zero Lateral Spread · Immutable Audit Dossier Available for Board &amp; Insurer
                </text>
              </g>
            </svg>
          )}

          {/* DIAGRAM 05: TOGAF 10 ADM & SABSA ENTERPRISE SOVEREIGN SECURITY BLUEPRINT */}
          {activeDiagram === 'togaf_sabsa_enterprise' && (
            <svg
              ref={activeSvgRef}
              viewBox="0 0 1040 350"
              className="w-full min-w-[760px] h-[330px] block select-none"
              role="img"
              aria-label="TOGAF 10 ADM Phases A through H mapped to SABSA enterprise security layers, RBAC/ABAC/PAM, Open-Source HSM (NetHSM / CrypTech), and EU Sovereign Data Centers"
            >
              <defs>
                <marker id="tg-arr-cyan" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#22d3ee" />
                </marker>
                <marker id="tg-arr-emerald" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#34d399" />
                </marker>
              </defs>

              {/* Left Column: TOGAF 10 ADM Governance Wheel */}
              <rect x="14" y="14" width="290" height="322" rx="10" fill="#0b1324" stroke="#1e3a5f" />
              <text x="28" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#22d3ee">
                TOGAF 10 ADM CYCLE (PHASES A–H)
              </text>
              <circle cx="158" cy="184" r="102" fill="none" stroke="#1e293b" strokeWidth="1.5" strokeDasharray="5 4" />
              {/* Center Requirements Hub */}
              <circle cx="158" cy="184" r="40" fill="#0f172a" stroke="#22d3ee" strokeWidth="1.8" />
              <text x="158" y="180" textAnchor="middle" fontSize="9" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                REQUIREMENTS
              </text>
              <text x="158" y="194" textAnchor="middle" fontSize="8" fontFamily="monospace" fill="#22d3ee">
                NIS2 · DORA
              </text>
              {[
                { code: 'A', label: 'Vision', x: 158, y: 74, group: 'vision_ab', color: '#fbbf24' },
                { code: 'B', label: 'Business', x: 236, y: 108, group: 'vision_ab', color: '#fbbf24' },
                { code: 'C', label: 'Info/IAM', x: 262, y: 184, group: 'data_c', color: '#34d399' },
                { code: 'D', label: 'Tech/HSM', x: 236, y: 260, group: 'tech_d', color: '#22d3ee' },
                { code: 'E', label: 'Opp/Sol', x: 158, y: 294, group: 'tech_d', color: '#22d3ee' },
                { code: 'F', label: 'Migrate', x: 80, y: 260, group: 'gov_gh', color: '#fb7185' },
                { code: 'G', label: 'Govern', x: 54, y: 184, group: 'gov_gh', color: '#fb7185' },
                { code: 'H', label: 'Change', x: 80, y: 108, group: 'gov_gh', color: '#fb7185' },
              ].map((p) => {
                const active = togafStage === p.group;
                return (
                  <g key={p.code}>
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={active ? 22 : 19}
                      fill={active ? '#0f172a' : '#090f1d'}
                      stroke={p.color}
                      strokeWidth={active ? 2.4 : 1.1}
                    />
                    <text x={p.x} y={p.y - 2} textAnchor="middle" fontSize="10" fontFamily="monospace" fontWeight="700" fill={p.color}>
                      {p.code}
                    </text>
                    <text x={p.x} y={p.y + 10} textAnchor="middle" fontSize="7.4" fontFamily="monospace" fill="#cbd5e1">
                      {p.label}
                    </text>
                  </g>
                );
              })}

              {/* Connector Wheel -> Continuum */}
              <line x1="304" y1="174" x2="334" y2="174" stroke="#22d3ee" strokeWidth="2.2" markerEnd="url(#tg-arr-cyan)" />

              {/* Right Column: 4-Layer TOGAF 10 x SABSA Enterprise Architecture Stack */}
              {[
                {
                  id: 'vision_ab' as const,
                  y: 14,
                  color: '#fbbf24',
                  fill: '#1e160a',
                  tag: 'TOGAF PHASES A–B · SABSA CONTEXTUAL & CONCEPTUAL',
                  title: 'Sovereign Board Governance, EU NIS2 / DORA Art. 26 & ANSSI SecNumCloud 3.2',
                  items: ['OIV / LPM Sovereign Risk Appetite', 'Cyber Insurance Underwriting (LMA5567)', 'Full-Circle EPC 360° Assurance'],
                },
                {
                  id: 'data_c' as const,
                  y: 97,
                  color: '#34d399',
                  fill: '#071f1a',
                  tag: 'TOGAF PHASE C · SABSA LOGICAL & INFORMATION SYSTEMS',
                  title: 'RBAC / ABAC Policy Engine, Four-Eyes JIT PAM & NIST FIPS 204 ML-DSA-65 PKI',
                  items: ['Privilege-Tier RBAC + ABAC Rules', 'WALLIX / CyberArk JIT Vault', '4-Tier ML-DSA-65 Signing Chains'],
                },
                {
                  id: 'tech_d' as const,
                  y: 180,
                  color: '#22d3ee',
                  fill: '#081b2c',
                  tag: 'TOGAF PHASES D–E · SABSA PHYSICAL & COMPONENT INFRASTRUCTURE',
                  title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Cluster, 15,000+ Multi-OS Firewalls & Dassault OUTSCALE / EU DCs',
                  items: ['4x Open-Source HSM (NetHSM / CrypTech) (FIPS 140-3 L3)', 'OpenBSD PF · eBPF · VXLAN/GENEVE', 'OUTSCALE · OVH · Equinix · Interxion'],
                },
                {
                  id: 'gov_gh' as const,
                  y: 263,
                  color: '#fb7185',
                  fill: '#230d16',
                  tag: 'TOGAF PHASES F–H · CONTINUOUS GOVERNANCE & CHANGE MANAGEMENT',
                  title: 'Autonomous <1.2s SOAR, NIST SP 800-88 Partition Zeroization & WORM Audit Custody',
                  items: ['Sub-15ms Tamper Zeroization Proofs', 'SHA-256 WORM Firestore Audit Trail', 'ArchiMate 3.2 · SVG · GIF89a Exports'],
                },
              ].map((layer) => {
                const active = togafStage === layer.id;
                return (
                  <g key={layer.id} opacity={active ? 1 : 0.62}>
                    <rect
                      x="338"
                      y={layer.y}
                      width="688"
                      height="73"
                      rx="9"
                      fill={active ? layer.fill : '#0b1222'}
                      stroke={active ? layer.color : '#1e293b'}
                      strokeWidth={active ? 2 : 1.1}
                    />
                    <text x="352" y={layer.y + 18} fontSize="9.2" fontFamily="monospace" fontWeight="700" fill={layer.color}>
                      {layer.tag}
                    </text>
                    <text x="352" y={layer.y + 37} fontSize="11" fontFamily="monospace" fontWeight="700" fill="#f1f5f9">
                      {layer.title}
                    </text>
                    {layer.items.map((chip, idx) => (
                      <g key={chip}>
                        <rect
                          x={352 + idx * 222}
                          y={layer.y + 45}
                          width="212"
                          height="20"
                          rx="4"
                          fill="#0f172a"
                          stroke="#334155"
                        />
                        <text x={360 + idx * 222} y={layer.y + 58} fontSize="8.5" fontFamily="monospace" fill="#cbd5e1">
                          {chip}
                        </text>
                      </g>
                    ))}
                  </g>
                );
              })}
            </svg>
          )}

          {/* DIAGRAM 06: OPEN-SOURCE HSM PKCS#11, ML-DSA-65 CHAIN & PARTITION ZEROIZATION MESH */}
          {activeDiagram === 'hsm7_mldsa_zeroization' && (
            <svg
              ref={activeSvgRef}
              viewBox="0 0 1040 350"
              className="w-full min-w-[760px] h-[330px] block select-none"
              role="img"
              aria-label="Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 high availability cluster, 4-tier ML-DSA-65 certificate chain, and FIPS 140-3 partition zeroization mesh"
            >
              <defs>
                <marker id="hs-arr-emerald" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#34d399" />
                </marker>
                <marker id="hs-arr-cyan" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#22d3ee" />
                </marker>
                <marker id="hs-arr-rose" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#fb7185" />
                </marker>
              </defs>

              {/* Left Panel: 4-Tier NIST FIPS 204 ML-DSA-65 Signing Certificate Chain */}
              <rect x="14" y="14" width="286" height="322" rx="10" fill="#071a18" stroke="#10b981" strokeWidth={hsmPosture === 'mldsa_sign' ? 2.2 : 1.2} />
              <text x="28" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#34d399">
                1. ML-DSA-65 SIGNING CERT CHAIN
              </text>
              {[
                { tier: 'T1 · Offline Sovereign Root', alg: 'ML-DSA-87 (OID .3.19)', sub: 'Air-Gapped Vault · 20-Yr', y: 50 },
                { tier: 'T2 · EU Issuing CA', alg: 'ML-DSA-65 (OID .3.18)', sub: 'SecNumCloud 3.2 · OCSP', y: 122 },
                { tier: 'T3 · HSM-7 Partition EK', alg: 'CKA_EXTRACTABLE=FALSE', sub: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) 7 Attestation', y: 194 },
                { tier: 'T4 · Active Leaf Signer', alg: 'FIPS 204 · 3,309B Sig', sub: 'SHA-256 Chain Verified', y: 266 },
              ].map((t, idx) => (
                <g key={t.tier}>
                  <rect x="28" y={t.y} width="258" height="54" rx="6" fill="#0f172a" stroke={hsmPosture === 'mldsa_sign' ? '#22d3ee' : '#059669'} />
                  <text x="38" y={t.y + 17} fontSize="9.8" fontFamily="monospace" fontWeight="700" fill="#ecfdf5">
                    {t.tier}
                  </text>
                  <text x="38" y={t.y + 33} fontSize="8.8" fontFamily="monospace" fill="#34d399">
                    {t.alg}
                  </text>
                  <text x="38" y={t.y + 47} fontSize="8.4" fontFamily="monospace" fill="#94a3b8">
                    {t.sub}
                  </text>
                  {idx < 3 && (
                    <line x1="157" y1={t.y + 54} x2="157" y2={t.y + 70} stroke="#34d399" strokeWidth="1.6" markerEnd="url(#hs-arr-emerald)" />
                  )}
                </g>
              ))}

              {/* Connector 1 -> 2 */}
              <line x1="300" y1="175" x2="332" y2="175" stroke={hsmPosture === 'mldsa_sign' ? '#22d3ee' : '#34d399'} strokeWidth="2.4" markerEnd={hsmPosture === 'mldsa_sign' ? 'url(#hs-arr-cyan)' : 'url(#hs-arr-emerald)'} />

              {/* Center Panel: 4-Node Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Cluster with Pulsing Health Rings */}
              <rect
                x="336"
                y="14"
                width="390"
                height="322"
                rx="10"
                fill="#0b1324"
                stroke={hsmPosture === 'zeroize_drill' ? '#f43f5e' : hsmPosture === 'mldsa_sign' ? '#22d3ee' : '#10b981'}
                strokeWidth="1.8"
              />
              <text x="352" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#e2e8f0">
                2. OPEN-SOURCE HSM HA CLUSTER (NETHSM / CRYPTECH PKCS#11 v3.0)
              </text>
              <text x="352" y="52" fontSize="9" fontFamily="monospace" fill="#94a3b8">
                NTLS Mutual-TLS Quorum · 3-of-5 Shamir M-of-N Quorum Dual-Custody · Live Health Rings
              </text>
              {[
                { id: 'HSM7-PAR-01', dc: 'OUTSCALE Paris PAR-2', slot: '0x0001', x: 352, y: 68 },
                { id: 'HSM7-FRA-02', dc: 'Equinix FR5 Frankfurt', slot: '0x0002', x: 540, y: 68 },
                { id: 'HSM7-LUX-03', dc: 'LuxConnect Bettembourg', slot: '0x0003', x: 352, y: 202 },
                { id: 'HSM7-MRS-04', dc: 'Interxion MRS2 Marseille', slot: '0x0004', x: 540, y: 202 },
              ].map((node, i) => {
                const isTarget = hsmPosture === 'zeroize_drill' && i === 3;
                const accent = isTarget ? '#f43f5e' : hsmPosture === 'mldsa_sign' ? '#22d3ee' : '#10b981';
                const statusTxt = isTarget ? 'ZEROIZING' : hsmPosture === 'mldsa_sign' ? 'SIGNING' : 'HA SYNCED';
                return (
                  <g key={node.id}>
                    <rect x={node.x} y={node.y} width="172" height="118" rx="8" fill="#0f172a" stroke={accent} strokeWidth={isTarget ? 2.2 : 1.4} />
                    {/* Concentric Health Ring Indicator */}
                    <circle cx={node.x + 26} cy={node.y + 30} r="15" fill="none" stroke={accent} strokeOpacity="0.35" strokeWidth="2" />
                    <circle cx={node.x + 26} cy={node.y + 30} r="10" fill="none" stroke={accent} strokeWidth="2.5" />
                    <text x={node.x + 26} y={node.y + 33} textAnchor="middle" fontSize="7.2" fontFamily="monospace" fontWeight="700" fill={accent}>
                      {isTarget ? '0b' : '99%'}
                    </text>
                    <text x={node.x + 48} y={node.y + 25} fontSize="10" fontFamily="monospace" fontWeight="700" fill="#f1f5f9">
                      {node.id}
                    </text>
                    <text x={node.x + 48} y={node.y + 40} fontSize="8.4" fontFamily="monospace" fill={accent}>
                      {statusTxt} · {node.slot}
                    </text>
                    <text x={node.x + 12} y={node.y + 66} fontSize="8.6" fontFamily="monospace" fill="#cbd5e1">
                      {node.dc}
                    </text>
                    <text x={node.x + 12} y={node.y + 84} fontSize="8.2" fontFamily="monospace" fill="#94a3b8">
                      FIPS 140-3 L3 · 1.4ms Wrap
                    </text>
                    <text x={node.x + 12} y={node.y + 102} fontSize="8.2" fontFamily="monospace" fill={isTarget ? '#fda4af' : '#34d399'}>
                      {isTarget ? 'NIST 800-88 Purge Active' : 'ML-DSA-65 + Zeroize Armed'}
                    </text>
                  </g>
                );
              })}

              {/* Connector 2 -> 3 */}
              <line x1="726" y1="175" x2="758" y2="175" stroke={hsmPosture === 'zeroize_drill' ? '#fb7185' : '#22d3ee'} strokeWidth="2.4" markerEnd={hsmPosture === 'zeroize_drill' ? 'url(#hs-arr-rose)' : 'url(#hs-arr-cyan)'} />

              {/* Right Panel: FIPS 140-3 Partition Zeroization & Tamper Mesh Proof Engine */}
              <rect x="762" y="14" width="264" height="322" rx="10" fill="#1e0c14" stroke="#fb7185" strokeWidth={hsmPosture === 'zeroize_drill' ? 2.2 : 1.2} />
              <text x="776" y="36" fontSize="10.5" fontFamily="monospace" fontWeight="700" fill="#fda4af">
                3. ZEROIZATION &amp; PROOF VAULT
              </text>
              {[
                { label: 'Active Tamper Sensor Mesh', val: 'Voltage · Thermal · Lid Switch', y: 54 },
                { label: 'NIST SP 800-88 Rev.1 Purge', val: 'Duration: 11.4 ms (< 15 ms SLA)', y: 124 },
                { label: 'Residual Key Entropy Check', val: '0.000 bits Verified Post-Wipe', y: 194 },
                { label: 'WORM Cryptographic Receipt', val: 'SHA-256 Digest + PED Witness', y: 264 },
              ].map((z) => (
                <g key={z.label}>
                  <rect x="776" y={z.y} width="236" height="56" rx="7" fill="#0f172a" stroke="#9f1239" />
                  <text x="788" y={z.y + 22} fontSize="9.6" fontFamily="monospace" fontWeight="700" fill="#ffe4e6">
                    {z.label}
                  </text>
                  <text x="788" y={z.y + 41} fontSize="8.8" fontFamily="monospace" fill="#fda4af">
                    {z.val}
                  </text>
                </g>
              ))}
            </svg>
          )}
        </div>

        {/* Bottom Architectural Proof Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1 text-xs">
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3.5 space-y-1">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-cyan-400 font-semibold">
              <Network className="w-3.5 h-3.5" />
              <span>Zero Vendor Lock-In</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              Every blueprint compiles natively to OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, Cilium, NSX-T 4.2, FortiOS, and PAN-OS.
            </p>
          </div>
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3.5 space-y-1">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-violet-400 font-semibold">
              <Cpu className="w-3.5 h-3.5" />
              <span>Line-Rate Overlay Decap</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              Full VXLAN (UDP/4789) and GENEVE (UDP/6081) RFC-compliant VNI &amp; TLV verification integrated with interactive D3 Geo-IP threat trajectories.
            </p>
          </div>
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3.5 space-y-1">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-emerald-400 font-semibold">
              <Lock className="w-3.5 h-3.5" />
              <span>EA &amp; Board-Ready Exports</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              Export any diagram directly into Archi, Sparx EA, BiZZdesign, or ARIS via Open Group ArchiMate 3.1 XML or standalone vector SVG.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
};
