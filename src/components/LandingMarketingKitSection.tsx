import React, { useState } from 'react';
import {
  ArrowUpRight,
  CheckCircle2,
  Download,
  FileCode2,
  FileText,
  Presentation,
  Scale,
  ShieldCheck,
} from 'lucide-react';
import { exportExecutiveDeckPdf } from './ExecutivePresentationDeck';
import {
  downloadCompetitiveBattlecardMarkdown,
  downloadExecutiveOnePagerHtml,
  downloadTechnicalDatasheetJson,
} from '../lib/marketingCollateralExport';

type CollateralTabId = 'one_pager' | 'deck' | 'battlecard' | 'datasheet';

interface LandingMarketingKitSectionProps {
  onOpenPresentation?: (initialSlideIndex?: number) => void;
  onLaunchConsole?: () => void;
}

const BATTLECARD_ROWS = [
  {
    dimension: 'Firewall Policy Validation',
    legacy: 'Separate OS consoles; blind production rule pushes',
    aegis: '15,000+ node unified plane with Pre-Flight Dry-Run Simulator',
    impact: 'Zero self-inflicted rule outages',
  },
  {
    dimension: 'Post-Quantum & HSM Proof',
    legacy: 'Manual PKCS#11 scripts; fragmented cert tracking',
    aegis: 'Open-Source HSM (NetHSM / CrypTech) live telemetry + ML-DSA-65 SHA-256 JSON artifact',
    impact: 'Instant FIPS 203/204 audit proof',
  },
  {
    dimension: 'Access & Escalation Control',
    legacy: 'Static RBAC roles with delayed SIEM log review',
    aegis: 'Live RBAC/ABAC/PAM four-eyes isolation & escalation stream',
    impact: 'Sub-second insider containment',
  },
  {
    dimension: 'Compliance & Flow Mapping',
    legacy: 'Annual Visio charts & manual NIS2/DORA spreadsheets',
    aegis: '20-flow verified Matrix of Flows + ArchiMate 3.2 / TOGAF 10 exports',
    impact: 'Up to 70% faster audit readiness',
  },
  {
    dimension: 'Ransomware Recovery',
    legacy: 'AD-joined backup catalogs exposed to lateral wipers',
    aegis: 'ANSSI 3-2-1-1-0 Atempo WORM clean-room + < 1.2 s SOAR isolate',
    impact: '18%–35% cyber insurance credit',
  },
];

const TECHNICAL_SPEC_GROUPS = [
  {
    title: 'Firewall & Overlay Plane',
    specs: [
      { label: 'Managed Fleet Scale', value: '15,000+ VRF / 24-bit VNI Nodes' },
      { label: 'Supported Engines', value: 'OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, NSX-T 4.2, Cilium' },
      { label: 'Overlay Inspection', value: 'VXLAN (RFC 7348 · UDP/4789) & GENEVE (RFC 8926 · UDP/6081)' },
      { label: 'Policy Validation', value: 'Single-packet + 5-payload Pre-Flight Dry-Run Sandbox' },
    ],
  },
  {
    title: 'Hardware Cryptography & QKD',
    specs: [
      { label: 'HSM Hardware', value: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (FIPS 140-3 L3 · PKCS#11 v3.0)' },
      { label: 'Post-Quantum Suite', value: 'ML-KEM-1024 (FIPS 203), ML-DSA-65 (FIPS 204), SLH-DSA (FIPS 205)' },
      { label: 'Quantum Key Links', value: 'ETSI GS QKD 014 / 015 / 020 (< 20 ms failover at QBER > 11%)' },
      { label: 'Provenance Export', value: 'SHA-256 Verified JSON Report + NIST SP 800-88 Zeroization Log' },
    ],
  },
  {
    title: 'Governance & Sovereign Hosting',
    specs: [
      { label: 'Identity & PAM', value: 'SPIFFE/SPIRE SVIDs, WALLIX Bastion v3, CyberArk, Four-Eyes JIT' },
      { label: 'Verified Flow Matrix', value: '13 architectural flows across 7 EU/ISO regulatory frameworks' },
      { label: 'EU Sovereign Blueprints', value: '3DS OUTSCALE (SecNumCloud 3.2), OVHcloud, Exoscale, Air-Gapped On-Prem' },
      { label: 'Architecture Exports', value: 'TOGAF 10 ADM (A–H), ArchiMate 3.2 XML, Vector SVG, GIF89a' },
    ],
  },
];

export const LandingMarketingKitSection: React.FC<LandingMarketingKitSectionProps> = ({
  onOpenPresentation,
  onLaunchConsole,
}) => {
  const [activeTab, setActiveTab] = useState<CollateralTabId>('one_pager');
  const [lastDownloaded, setLastDownloaded] = useState<string | null>(null);

  const handleDownload = (label: string, fn: () => void) => {
    fn();
    setLastDownloaded(label);
    window.setTimeout(() => setLastDownloaded(null), 4500);
  };

  return (
    <section
      id="collateral"
      className="scroll-mt-24 max-w-7xl mx-auto px-6 py-20 border-t border-slate-800/80"
    >
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 mb-10">
        <div className="max-w-3xl space-y-3">
          <p className="text-xs font-medium text-cyan-400">
            Executive Marketing Kit · Board Briefings · Procurement Enablement
          </p>
          <h2
            className="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight text-slate-100"
            style={{ textWrap: 'balance' }}
          >
            Board-Ready Collateral You Can Share With Committees Today
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Inspect or download the current AegisCore executive brief, 10-slide boardroom presentation, 5-tool CISO consolidation battlecard, and machine-readable technical datasheet—aligned directly to live platform telemetry.
          </p>
        </div>

        {lastDownloaded && (
          <div className="inline-flex items-center gap-2 text-xs font-mono text-emerald-400">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>Exported {lastDownloaded}</span>
          </div>
        )}
      </div>

      {/* Tabbed Collateral Switcher */}
      <div
        role="tablist"
        aria-label="Marketing collateral materials"
        className="flex flex-wrap items-center gap-2 pb-6 border-b border-slate-800/80"
      >
        {(
          [
            { id: 'one_pager', label: 'Executive Solution Brief', icon: FileText },
            { id: 'deck', label: '12-Slide Board Deck', icon: Presentation },
            { id: 'battlecard', label: 'CISO & Procurement Battlecard', icon: Scale },
            { id: 'datasheet', label: 'Technical Datasheet', icon: FileCode2 },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              role="tab"
              aria-selected={isActive}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                isActive
                  ? 'bg-cyan-400 text-slate-950'
                  : 'bg-slate-900/70 text-slate-300 border border-slate-800 hover:border-slate-700 hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Active Collateral Preview & Download Panel */}
      <div className="mt-8 rounded-xl border border-slate-800 bg-slate-900/45 overflow-hidden">
        {activeTab === 'one_pager' && (
          <div className="p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            <div className="lg:col-span-7 space-y-5">
              <div className="space-y-2">
                <div className="text-xs font-mono text-cyan-400">
                  Executive One-Pager · Print-Ready HTML / PDF Format
                </div>
                <h3 className="text-xl font-bold text-slate-100">
                  One European Command Plane for Firewalls, Post-Quantum HSMs &amp; Sovereign Compliance
                </h3>
                <p className="text-sm text-slate-300 leading-relaxed">
                  Written for CISOs, Audit Committees, and Infrastructure Directors evaluating tool consolidation before NIS2 and DORA enforcement deadlines. Summarizes platform architecture, quantified containment metrics, and regulatory evidence outputs on two clean pages.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
                <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-1">
                  <div className="text-xs font-semibold text-slate-100">Pre-Flight Policy Certainty</div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Every multi-OS firewall rule change is dry-run validated against packet payloads before touching production VRF/VNI nodes.
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-1">
                  <div className="text-xs font-semibold text-slate-100">Cryptographic Hardware Proof</div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Open-Source HSM (Nitrokey NetHSM / CrypTech) telemetry, 4-tier ML-DSA-65 signing chains, and NIST SP 800-88 zeroization logs export as verified JSON bundles.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4 pt-2">
                <button
                  type="button"
                  onClick={() =>
                    handleDownload('Executive Solution Brief (HTML/Print PDF)', downloadExecutiveOnePagerHtml)
                  }
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  <span>Download Executive One-Pager</span>
                </button>
                {onLaunchConsole && (
                  <button
                    type="button"
                    onClick={onLaunchConsole}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <span>Verify live telemetry in Console</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>

            <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-slate-950/80 p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <span className="text-xs font-semibold text-slate-200">Included Brief Sections</span>
                <span className="text-[11px] font-mono text-slate-400">2 Pages · A4 / Letter</span>
              </div>
              <ul className="space-y-2.5 text-xs text-slate-300">
                <li className="flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>Quantified executive scorecard (15,000+ nodes, &lt; 1.2 s containment, FIPS 140-3 L3 HSM Vault, 20 verified flows)</span>
                </li>
                <li className="flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>Autonomous CVE / Zero-Day / Dark-Web sync agents &amp; scheduled MISP 2.4 / STIX 2.1 / TAXII 2.1 feed exports</span>
                </li>
                <li className="flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>Hybrid Thales Luna HSM-7 &amp; Nitrokey NetHSM TTL key rotation, PBKDF2 + AES-256-GCM encrypted backup vault &amp; Shamir 3-of-5 recovery</span>
                </li>
                <li className="flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>7-framework compliance matrix (NIS2, DORA, SecNumCloud 3.2, PCI-DSS v4.0.1, IEC 62443) + USPTO 37 CFR filing documentation</span>
                </li>
              </ul>
            </div>
          </div>
        )}

        {activeTab === 'deck' && (
          <div className="p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            <div className="lg:col-span-7 space-y-4">
              <div className="text-xs font-mono text-cyan-400">
                Interactive 12-Slide Boardroom Presentation · Fullscreen &amp; PDF Export
              </div>
              <h3 className="text-xl font-bold text-slate-100">
                Walk Executive Committees Through Architecture, HSM Custody, Threat Sync &amp; IP Moat
              </h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Includes presenter speaker notes, live deep-links from every slide directly into the matching console module, and one-click vector PDF export for offline board and investor distribution.
              </p>
              <div className="flex flex-wrap items-center gap-4 pt-2">
                {onOpenPresentation && (
                  <button
                    type="button"
                    onClick={() => onOpenPresentation(0)}
                    className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <Presentation className="w-4 h-4" />
                    <span>Launch Interactive 12-Slide Deck</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => handleDownload('12-Slide Executive Deck (PDF)', exportExecutiveDeckPdf)}
                  className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-200 border border-slate-700 hover:border-cyan-500/60 hover:text-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  <span>Export Board Deck PDF</span>
                </button>
              </div>
            </div>

            <div className="lg:col-span-5 grid grid-cols-2 gap-3 text-xs">
              {[
                { num: '01', idx: 0, name: 'Sovereign Defense Thesis' },
                { num: '03', idx: 2, name: '6-Tier Firewall & Dry-Run' },
                { num: '04', idx: 3, name: 'Behavioral ZTNA & AI SOAR' },
                { num: '05', idx: 4, name: 'ECMP, IS-IS & Routing Lab' },
                { num: '06', idx: 5, name: 'ANSSI & Atempo Recovery' },
                { num: '08', idx: 7, name: '1 GW Waterless AI EPC' },
                { num: '11', idx: 10, name: 'HSM Vault, Sync Agents & USPTO' },
                { num: '12', idx: 11, name: '90-Day Pilot & Enterprise ROI' },
              ].map((slide) => (
                <button
                  key={slide.num}
                  type="button"
                  onClick={() => onOpenPresentation?.(slide.idx)}
                  className="text-left p-3 rounded-lg bg-slate-950/75 border border-slate-800 hover:border-cyan-500/50 transition-colors cursor-pointer"
                >
                  <div className="font-mono text-[11px] text-cyan-400 tabular-nums">Slide {slide.num}</div>
                  <div className="font-semibold text-slate-200 mt-0.5">{slide.name}</div>
                </button>
              ))}
            </div>
          </div>
        )}

        {activeTab === 'battlecard' && (
          <div className="p-6 sm:p-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="text-xs font-mono text-cyan-400">
                  5-Tool Consolidation Battlecard · Legacy Stack vs. AegisCore
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  Replace Five Disconnected Consoles With One Auditable Control Plane
                </h3>
              </div>
              <button
                type="button"
                onClick={() =>
                  handleDownload('CISO & Procurement Battlecard (Markdown)', downloadCompetitiveBattlecardMarkdown)
                }
                className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Download Battlecard (.md)</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-3 pr-4 font-semibold">Capability</th>
                    <th className="py-3 px-4 font-semibold">Legacy Multi-Vendor Stack</th>
                    <th className="py-3 px-4 font-semibold text-cyan-400">AegisCore Sovereign Plane</th>
                    <th className="py-3 pl-4 font-semibold">Measured Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {BATTLECARD_ROWS.map((row) => (
                    <tr key={row.dimension} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3.5 pr-4 font-semibold text-slate-100 whitespace-nowrap">
                        {row.dimension}
                      </td>
                      <td className="py-3.5 px-4 text-slate-400">{row.legacy}</td>
                      <td className="py-3.5 px-4 text-slate-200 font-medium">{row.aegis}</td>
                      <td className="py-3.5 pl-4 text-emerald-400 font-mono whitespace-nowrap">
                        {row.impact}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'datasheet' && (
          <div className="p-6 sm:p-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="text-xs font-mono text-cyan-400">
                  Technical Specification · Protocols, Cryptography &amp; Sovereign Deployment
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  Verified Engineering Specifications for Architecture &amp; Security Review
                </h3>
              </div>
              <button
                type="button"
                onClick={() =>
                  handleDownload('Technical Datasheet (JSON)', downloadTechnicalDatasheetJson)
                }
                className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Download Datasheet (.json)</span>
              </button>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
              {TECHNICAL_SPEC_GROUPS.map((group) => (
                <div
                  key={group.title}
                  className="p-5 rounded-lg bg-slate-950/75 border border-slate-800 space-y-4"
                >
                  <h4 className="text-sm font-bold text-slate-100 border-b border-slate-800 pb-2.5">
                    {group.title}
                  </h4>
                  <dl className="space-y-3 text-xs">
                    {group.specs.map((spec) => (
                      <div key={spec.label} className="space-y-0.5">
                        <dt className="text-slate-400">{spec.label}</dt>
                        <dd className="text-slate-200 font-medium leading-relaxed">{spec.value}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
