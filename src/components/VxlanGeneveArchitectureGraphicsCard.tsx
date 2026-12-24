import React, { useState } from 'react';
import { ArrowUpRight, Download, Layers, Network } from 'lucide-react';
import vxlanArchImg from '../assets/images/vxlan_rfc7348_architecture_1798052530201.jpg';
import geneveArchImg from '../assets/images/geneve_rfc8926_architecture_1798052537921.jpg';

interface VxlanGeneveArchitectureGraphicsCardProps {
  onOpenDeepRfcView?: () => void;
}

type OverlayViewMode = 'split' | 'vxlan' | 'geneve';

export const VxlanGeneveArchitectureGraphicsCard: React.FC<
  VxlanGeneveArchitectureGraphicsCardProps
> = ({ onOpenDeepRfcView }) => {
  const [viewMode, setViewMode] = useState<OverlayViewMode>('split');

  const handleDownloadPacketSvg = () => {
    const svgEl = document.getElementById('aegis-vxlan-geneve-packet-svg');
    if (!svgEl) return;
    const serialized = new XMLSerializer().serializeToString(svgEl);
    const blob = new Blob([serialized], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegiscore-vxlan-geneve-architecture.svg';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/55 overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
            <Layers className="w-3.5 h-3.5" />
            <span>Overlay Network Virtualization Graphics · IETF RFC 7348 &amp; RFC 8926</span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            VXLAN &amp; GENEVE Multi-Tenant Overlay Architecture Visuals
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              { id: 'split', label: 'Side-by-Side' },
              { id: 'vxlan', label: 'VXLAN (RFC 7348)' },
              { id: 'geneve', label: 'GENEVE (RFC 8926)' },
            ] as const
          ).map((mode) => (
            <button
              key={mode.id}
              type="button"
              onClick={() => setViewMode(mode.id)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
                viewMode === mode.id
                  ? 'bg-cyan-400 text-slate-950'
                  : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
              }`}
            >
              {mode.label}
            </button>
          ))}

          <button
            type="button"
            onClick={handleDownloadPacketSvg}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-200 border border-slate-700 hover:border-cyan-500/60 rounded-lg cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>SVG</span>
          </button>

          {onOpenDeepRfcView && (
            <button
              type="button"
              onClick={onOpenDeepRfcView}
              className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 pl-1 cursor-pointer"
            >
              <span>Deep RFC Lab</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      <div className="p-5 space-y-6">
        {/* High-Resolution Isometric Architectural Graphics */}
        <div
          className={`grid grid-cols-1 ${
            viewMode === 'split' ? 'lg:grid-cols-2' : ''
          } gap-5`}
        >
          {(viewMode === 'split' || viewMode === 'vxlan') && (
            <article className="rounded-xl border border-slate-800 bg-[#070b14] overflow-hidden flex flex-col">
              <div className="relative aspect-[16/9] overflow-hidden border-b border-slate-800">
                <img
                  src={vxlanArchImg}
                  alt="Isometric VXLAN RFC 7348 Spine-Leaf VTEP overlay fabric architecture with isolated tenant VNIs"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#070b14]/90 via-[#070b14]/15 to-transparent" />
                <div className="absolute top-3 left-4 right-4 flex items-center justify-between text-[11px] font-mono">
                  <span className="text-cyan-300 font-semibold">VXLAN · RFC 7348</span>
                  <span className="text-slate-200">UDP/4789 · 24-bit VNI (16.7M Tenants)</span>
                </div>
                <div className="absolute bottom-3 left-4 right-4 space-y-0.5">
                  <div className="text-sm font-bold text-slate-100">
                    Spine-Leaf VTEP Fabric &amp; BGP EVPN Control Plane
                  </div>
                  <p className="text-xs text-slate-300">
                    Fixed 8-byte encapsulation wrapping Layer-2 Ethernet frames over Layer-3 ECMP underlay spines with VRF-isolated tenant conduits.
                  </p>
                </div>
              </div>
              <div className="p-4 grid grid-cols-3 gap-3 text-xs font-mono">
                <div>
                  <div className="text-[10px] text-slate-500">HEADER OVERHEAD</div>
                  <div className="text-cyan-300 font-semibold tabular-nums">50 Bytes Fixed</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">CONTROL PLANE</div>
                  <div className="text-emerald-400 font-semibold">MP-BGP EVPN</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">FIREWALL GUARD</div>
                  <div className="text-slate-100 font-semibold">VNI Tenant Lock</div>
                </div>
              </div>
            </article>
          )}

          {(viewMode === 'split' || viewMode === 'geneve') && (
            <article className="rounded-xl border border-slate-800 bg-[#070b14] overflow-hidden flex flex-col">
              <div className="relative aspect-[16/9] overflow-hidden border-b border-slate-800">
                <img
                  src={geneveArchImg}
                  alt="Isometric GENEVE RFC 8926 extensible TLV security overlay fabric connecting hypervisors and service-chaining nodes"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#070b14]/90 via-[#070b14]/15 to-transparent" />
                <div className="absolute top-3 left-4 right-4 flex items-center justify-between text-[11px] font-mono">
                  <span className="text-purple-300 font-semibold">GENEVE · RFC 8926</span>
                  <span className="text-slate-200">UDP/6081 · Extensible TLV Options</span>
                </div>
                <div className="absolute bottom-3 left-4 right-4 space-y-0.5">
                  <div className="text-sm font-bold text-slate-100">
                    Extensible TLV Security Metadata &amp; NSX-T / eBPF Service Chaining
                  </div>
                  <p className="text-xs text-slate-300">
                    Variable-length Type-Length-Value headers carry SPIFFE identity, Purdue zone tags, and Critical-bit telemetry directly inside each packet.
                  </p>
                </div>
              </div>
              <div className="p-4 grid grid-cols-3 gap-3 text-xs font-mono">
                <div>
                  <div className="text-[10px] text-slate-500">HEADER OVERHEAD</div>
                  <div className="text-purple-300 font-semibold tabular-nums">50 + 0..252 B TLV</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">TARGET ENGINES</div>
                  <div className="text-emerald-400 font-semibold">NSX-T · OVN · eBPF</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">SECURITY CHECK</div>
                  <div className="text-slate-100 font-semibold">Critical-Bit TLV</div>
                </div>
              </div>
            </article>
          )}
        </div>

        {/* Crisp Interactive Vector Packet Header & Encapsulation Comparison SVG */}
        <div className="rounded-xl border border-slate-800 bg-[#050811] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-200">
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span>Wire-Level Encapsulation Anatomy: VXLAN (UDP/4789) vs. GENEVE (UDP/6081)</span>
            </span>
            <span className="font-mono text-slate-400">
              Inner L2/L3 Frames Encrypted Inside PQC IPsec / WireGuard Underlay
            </span>
          </div>

          <div className="overflow-x-auto">
            <svg
              id="aegis-vxlan-geneve-packet-svg"
              viewBox="0 0 880 215"
              className="w-full min-w-[680px] h-auto"
              role="img"
              aria-label="VXLAN RFC 7348 and GENEVE RFC 8926 packet encapsulation header diagram"
            >
              {/* Row 1: VXLAN */}
              <text x="12" y="24" fill="#22d3ee" fontSize="11" fontFamily="monospace" fontWeight="700">
                VXLAN (RFC 7348) · Fixed 8-Byte Header · UDP Port 4789
              </text>
              <rect x="12" y="34" width="110" height="54" rx="5" fill="#0f172a" stroke="#334155" />
              <text x="67" y="57" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">Outer Eth</text>
              <text x="67" y="73" textAnchor="middle" fill="#64748b" fontSize="9" fontFamily="monospace">14 Bytes</text>

              <rect x="128" y="34" width="110" height="54" rx="5" fill="#0f172a" stroke="#334155" />
              <text x="183" y="57" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">Outer IP</text>
              <text x="183" y="73" textAnchor="middle" fill="#64748b" fontSize="9" fontFamily="monospace">20 B (ECMP)</text>

              <rect x="244" y="34" width="106" height="54" rx="5" fill="#0c1e2e" stroke="#0891b2" />
              <text x="297" y="57" textAnchor="middle" fill="#67e8f9" fontSize="10" fontFamily="monospace">UDP 4789</text>
              <text x="297" y="73" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">8 B (Src Hash)</text>

              <rect x="356" y="34" width="190" height="54" rx="5" fill="#082f49" stroke="#22d3ee" strokeWidth="1.5" />
              <text x="451" y="56" textAnchor="middle" fill="#22d3ee" fontSize="10.5" fontFamily="monospace" fontWeight="700">
                VXLAN Header (8 B)
              </text>
              <text x="451" y="73" textAnchor="middle" fill="#e0f2fe" fontSize="9" fontFamily="monospace">
                Flags (I=1) · 24-bit VNI
              </text>

              <rect x="552" y="34" width="316" height="54" rx="5" fill="#052e16" stroke="#10b981" />
              <text x="710" y="56" textAnchor="middle" fill="#34d399" fontSize="10.5" fontFamily="monospace" fontWeight="700">
                Inner Tenant Ethernet Frame + Payload
              </text>
              <text x="710" y="73" textAnchor="middle" fill="#a7f3d0" fontSize="9" fontFamily="monospace">
                Isolated Tenant VRF / Purdue Zone · Optional PQC Tunnel
              </text>

              {/* Row 2: GENEVE */}
              <text x="12" y="122" fill="#c084fc" fontSize="11" fontFamily="monospace" fontWeight="700">
                GENEVE (RFC 8926) · Extensible 8 B + Variable TLV Options · UDP Port 6081
              </text>
              <rect x="12" y="132" width="110" height="58" rx="5" fill="#0f172a" stroke="#334155" />
              <text x="67" y="157" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">Outer Eth</text>
              <text x="67" y="173" textAnchor="middle" fill="#64748b" fontSize="9" fontFamily="monospace">14 Bytes</text>

              <rect x="128" y="132" width="110" height="58" rx="5" fill="#0f172a" stroke="#334155" />
              <text x="183" y="157" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">Outer IP</text>
              <text x="183" y="173" textAnchor="middle" fill="#64748b" fontSize="9" fontFamily="monospace">20 B (Underlay)</text>

              <rect x="244" y="132" width="106" height="58" rx="5" fill="#1e1035" stroke="#9333ea" />
              <text x="297" y="157" textAnchor="middle" fill="#d8b4fe" fontSize="10" fontFamily="monospace">UDP 6081</text>
              <text x="297" y="173" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">8 B (Entropy)</text>

              <rect x="356" y="132" width="144" height="58" rx="5" fill="#2e1065" stroke="#a855f7" strokeWidth="1.5" />
              <text x="428" y="155" textAnchor="middle" fill="#e9d5ff" fontSize="10" fontFamily="monospace" fontWeight="700">
                GENEVE Base (8 B)
              </text>
              <text x="428" y="172" textAnchor="middle" fill="#c084fc" fontSize="8.8" fontFamily="monospace">
                OptLen · O/C · 24b VNI
              </text>

              <rect x="506" y="132" width="166" height="58" rx="5" fill="#3b1d0b" stroke="#f59e0b" strokeWidth="1.5" />
              <text x="589" y="155" textAnchor="middle" fill="#fcd34d" fontSize="10" fontFamily="monospace" fontWeight="700">
                TLV Options (0–252 B)
              </text>
              <text x="589" y="172" textAnchor="middle" fill="#fde68a" fontSize="8.5" fontFamily="monospace">
                SPIFFE ID · SecGroup · INT
              </text>

              <rect x="678" y="132" width="190" height="58" rx="5" fill="#052e16" stroke="#10b981" />
              <text x="773" y="155" textAnchor="middle" fill="#34d399" fontSize="10" fontFamily="monospace" fontWeight="700">
                Inner Frame + Payload
              </text>
              <text x="773" y="172" textAnchor="middle" fill="#a7f3d0" fontSize="8.8" fontFamily="monospace">
                NSX-T DFW / eBPF Enforced
              </text>
            </svg>
          </div>
        </div>
      </div>
    </section>
  );
};
