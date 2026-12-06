import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Anchor,
  CheckCircle2,
  Radio,
  Satellite,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

interface UaeIndiaCable {
  id: string;
  name: string;
  uaeLanding: string;
  indiaLanding: string;
  lengthKm: string;
  rttMs: number;
  capacity: string;
  operators: string;
  routeProfile: 'DIRECT_ARABIAN_SEA' | 'EURASIA_TRANSIT' | 'BYPASS_HYPERSCALE';
  hormuzExposed: boolean;
  notes: string;
}

interface SatcomFallbackLink {
  id: string;
  constellation: string;
  orbit: 'LEO' | 'MEO' | 'GEO';
  rttMs: number;
  throughput: string;
  gateways: string;
  role: string;
}

const UAE_INDIA_SUBSEA_CABLES: UaeIndiaCable[] = [
  {
    id: 'uae-in-eig',
    name: 'EIG (Europe India Gateway)',
    uaeLanding: 'Fujairah CLS (UAE)',
    indiaLanding: 'Mumbai CLS (IN)',
    lengthKm: '15,000 km (~2,150 km UAE–IN)',
    rttMs: 28.4,
    capacity: '3.84–24 Tbps (Coherent)',
    operators: 'e& (Etisalat), Bharti Airtel, Vodafone, Verizon, Omantel',
    routeProfile: 'EURASIA_TRANSIT',
    hormuzExposed: false,
    notes: 'Lands outside Strait of Hormuz on Gulf of Oman coast (Fujairah) directly into Mumbai.',
  },
  {
    id: 'uae-in-imewe',
    name: 'IMEWE (India-Middle East-Western Europe)',
    uaeLanding: 'Fujairah CLS (UAE)',
    indiaLanding: 'Mumbai CLS (IN)',
    lengthKm: '12,091 km (~2,080 km UAE–IN)',
    rttMs: 27.6,
    capacity: '24 Tbps Upgraded',
    operators: 'e&, Bharti Airtel, Tata Communications, Orange, Telecom Egypt',
    routeProfile: 'EURASIA_TRANSIT',
    hormuzExposed: false,
    notes: 'High-availability consortium trunk bridging Fujairah east coast directly across the Arabian Sea.',
  },
  {
    id: 'uae-in-bbg',
    name: 'BBG (Bay of Bengal Gateway)',
    uaeLanding: 'Fujairah CLS (UAE)',
    indiaLanding: 'Mumbai & Chennai (IN)',
    lengthKm: '8,100 km',
    rttMs: 29.2,
    capacity: '55+ Tbps',
    operators: 'e&, Reliance Jio, Omantel, Vodafone, Dialog, Telekom Malaysia',
    routeProfile: 'DIRECT_ARABIAN_SEA',
    hormuzExposed: false,
    notes: 'Dual Indian landings (West coast Mumbai + East coast Chennai) with Fujairah Gulf-of-Oman diversity.',
  },
  {
    id: 'uae-in-falcon',
    name: 'FALCON (GCX Gulf–India)',
    uaeLanding: 'Fujairah & Dubai (UAE)',
    indiaLanding: 'Mumbai & Thiruvananthapuram (IN)',
    lengthKm: '10,300 km',
    rttMs: 31.4,
    capacity: '12.8 Tbps',
    operators: 'Global Cloud Xchange (GCX), du, e&',
    routeProfile: 'DIRECT_ARABIAN_SEA',
    hormuzExposed: true,
    notes: 'Dual UAE loops (Dubai inner Gulf + Fujairah outer coast) with southern Kerala landing option.',
  },
  {
    id: 'uae-in-tgn-gulf',
    name: 'Tata TGN-Gulf',
    uaeLanding: 'Fujairah CLS (UAE)',
    indiaLanding: 'Mumbai Versova (IN)',
    lengthKm: '4,469 km',
    rttMs: 26.8,
    capacity: '40+ Tbps',
    operators: 'Tata Communications, e&, Bahrain/Qatar/Oman partners',
    routeProfile: 'DIRECT_ARABIAN_SEA',
    hormuzExposed: false,
    notes: 'Low-latency express Gulf–Mumbai financial corridor favored for sovereign DCI & market-data links.',
  },
  {
    id: 'uae-in-aae1',
    name: 'AAE-1 (Asia Africa Europe-1)',
    uaeLanding: 'Fujairah CLS (UAE)',
    indiaLanding: 'Mumbai Versova (IN)',
    lengthKm: '25,000 km total',
    rttMs: 28.9,
    capacity: '40+ Tbps',
    operators: 'Reliance Jio, e&, Omantel, Ooredoo, PCCW Global',
    routeProfile: 'EURASIA_TRANSIT',
    hormuzExposed: false,
    notes: 'High-capacity consortium express path linking Fujairah straight into Reliance Jio Mumbai CLS.',
  },
  {
    id: 'uae-in-2africa-pearls',
    name: '2Africa PEARLS (Gulf–India Branch)',
    uaeLanding: 'Abu Dhabi / Kalba / Fujairah (UAE)',
    indiaLanding: 'Mumbai CLS (IN)',
    lengthKm: '45,000 km system',
    rttMs: 25.4,
    capacity: '180 Tbps SDM',
    operators: 'Meta, Bharti Airtel, e&, stc, Vodafone, Orange',
    routeProfile: 'BYPASS_HYPERSCALE',
    hormuzExposed: true,
    notes: '16-pair SDM hyperscale architecture with Kalba (outer coast) + Abu Dhabi (inner Gulf) dual branches.',
  },
  {
    id: 'uae-in-iex',
    name: 'IEX (India-Europe-Xpress)',
    uaeLanding: 'Gulf / Oman-UAE Interconnect',
    indiaLanding: 'Mumbai CLS (IN)',
    lengthKm: '9,775 km',
    rttMs: 26.1,
    capacity: '200+ Tbps',
    operators: 'Reliance Jio (SubCom Build)',
    routeProfile: 'BYPASS_HYPERSCALE',
    hormuzExposed: false,
    notes: 'Next-gen 200+ Tbps trunk paired with IAX, integrating Gulf/UAE terrestrial-subsea express transit into Mumbai.',
  },
  {
    id: 'uae-in-smw',
    name: 'SEA-ME-WE 4 / 5 / 6 (Gulf–India Spans)',
    uaeLanding: 'Fujairah / Abu Dhabi (UAE)',
    indiaLanding: 'Mumbai, Kochi & Chennai (IN)',
    lengthKm: '21,700 km (SMW6)',
    rttMs: 27.2,
    capacity: '126 Tbps (SMW6)',
    operators: 'Singtel, Orange, Bharti Airtel, e&, Telecom Egypt, stc',
    routeProfile: 'EURASIA_TRANSIT',
    hormuzExposed: false,
    notes: 'Multi-generation consortium diversity spanning Mumbai, Kochi (Cochin), and Chennai landing stations.',
  },
  {
    id: 'uae-in-gbics-fea',
    name: 'GBICS / MENA & FEA (FLAG Europe-Asia)',
    uaeLanding: 'Fujairah & Dubai (UAE)',
    indiaLanding: 'Mumbai CLS (IN)',
    lengthKm: '9,400–28,000 km',
    rttMs: 29.8,
    capacity: '30+ Tbps Combined',
    operators: 'Gulf Bridge International (GBI), Sify, GCX, Tata Communications',
    routeProfile: 'DIRECT_ARABIAN_SEA',
    hormuzExposed: true,
    notes: 'Provides inner-Gulf enterprise ring protection with Sify/GCX Mumbai peering handoffs.',
  },
  {
    id: 'uae-in-tw1-raman',
    name: 'TW1 (Transworld-1) & Blue-Raman Bypass',
    uaeLanding: 'Fujairah (UAE) / Oman Terrestrial Bridge',
    indiaLanding: 'Mumbai (IN) via Arabian Sea',
    lengthKm: '1,300 km (TW1) · Raman Express',
    rttMs: 27.9,
    capacity: '200+ Tbps (Raman)',
    operators: 'Transworld Associates · Google / Omantel (Raman)',
    routeProfile: 'BYPASS_HYPERSCALE',
    hormuzExposed: false,
    notes: 'Blue-Raman bypasses Egypt/Red Sea chokepoints via Jordan–Saudi–Oman into Mumbai, complementing UAE terrestrial feeds.',
  },
];

const UAE_INDIA_SATCOM_FALLBACKS: SatcomFallbackLink[] = [
  {
    id: 'sat-oneweb-leo',
    constellation: 'Eutelsat OneWeb (LEO)',
    orbit: 'LEO',
    rttMs: 58,
    throughput: '1.5 Gbps Committed Enterprise Trunk',
    gateways: 'UAE Gateway (Space42/Al Ain) ↔ India Gateways (Gujarat / Tamil Nadu · Bharti)',
    role: 'Primary low-latency orbital failover for ZTNA control-plane & financial signaling during multi-cable subsea cuts.',
  },
  {
    id: 'sat-o3b-mpower',
    constellation: 'SES O3b mPOWER (MEO)',
    orbit: 'MEO',
    rttMs: 132,
    throughput: '10 Gbps Steerable Multi-Beam Carrier Backhaul',
    gateways: 'Dubai / Fujairah Teleport ↔ Mumbai / Pune Teleport',
    role: 'High-throughput MEO trunking preserving bulk Ceph/Cinder off-site replication & telecom backhaul.',
  },
  {
    id: 'sat-yahsat-geo',
    constellation: 'Space42 / Yahsat (Al Yah 2/3 & Thuraya-4 GEO)',
    orbit: 'GEO',
    rttMs: 540,
    throughput: '450 Mbps Sovereign Ka/L-Band Protected',
    gateways: 'Abu Dhabi Al Yah Teleport ↔ Pan-India Sovereign Footprint',
    role: 'Sovereign UAE out-of-band command-and-control (OOB C2), HSM key attestation, and emergency SCADA telemetry.',
  },
];

export const UaeIndiaFiberSatcomPanel: React.FC = () => {
  const [landingFilter, setLandingFilter] = useState<'ALL' | 'FUJAIRAH' | 'ABU_DHABI_DUBAI' | 'KOCHI_CHENNAI'>('ALL');
  const [cutSimulated, setCutSimulated] = useState<boolean>(false);
  const [lastEventZ, setLastEventZ] = useState<string>(() => formatZuluTime());

  const filteredCables = useMemo(() => {
    return UAE_INDIA_SUBSEA_CABLES.filter((c) => {
      if (landingFilter === 'FUJAIRAH') return c.uaeLanding.toLowerCase().includes('fujairah');
      if (landingFilter === 'ABU_DHABI_DUBAI')
        return (
          c.uaeLanding.toLowerCase().includes('abu dhabi') ||
          c.uaeLanding.toLowerCase().includes('dubai') ||
          c.uaeLanding.toLowerCase().includes('kalba')
        );
      if (landingFilter === 'KOCHI_CHENNAI')
        return (
          c.indiaLanding.toLowerCase().includes('kochi') ||
          c.indiaLanding.toLowerCase().includes('chennai') ||
          c.indiaLanding.toLowerCase().includes('thiruvananthapuram')
        );
      return true;
    });
  }, [landingFilter]);

  const activeSubseaCount = useMemo(() => {
    if (!cutSimulated) return UAE_INDIA_SUBSEA_CABLES.length;
    return UAE_INDIA_SUBSEA_CABLES.filter((c) => !c.hormuzExposed).length;
  }, [cutSimulated]);

  const handleToggleCut = () => {
    setCutSimulated((prev) => !prev);
    setLastEventZ(formatZuluTime());
  };

  return (
    <div className="pt-5 border-t border-slate-800 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={cutSimulated ? 'text-amber-300 font-semibold' : 'text-emerald-300 font-semibold'}>
              {cutSimulated
                ? `Hormuz Inner-Gulf Cut Active · ${activeSubseaCount}/${UAE_INDIA_SUBSEA_CABLES.length} Outer-Coast Fibers + 3 Satcom Armed`
                : `${UAE_INDIA_SUBSEA_CABLES.length} UAE ↔ India Subsea Systems Active · 3 Satcom Orbits Standby`}
            </span>
            <span aria-hidden="true">·</span>
            <span>Fujairah / Abu Dhabi / Dubai ↔ Mumbai / Kochi / Chennai</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Verified {lastEventZ}</span>
          </div>

          <h3 className="text-sm sm:text-base font-bold text-slate-100 flex items-center gap-2">
            <Anchor className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>UAE ↔ India Subsea Fiber Corridor &amp; Multi-Orbit Satcom Failover</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <div
            role="group"
            aria-label="Filter UAE to India landing points"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800"
          >
            {(
              [
                { id: 'ALL', label: 'All Corridors (11)' },
                { id: 'FUJAIRAH', label: 'Fujairah Outer Coast' },
                { id: 'ABU_DHABI_DUBAI', label: 'Abu Dhabi / Dubai' },
                { id: 'KOCHI_CHENNAI', label: 'Kochi / Chennai' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLandingFilter(opt.id)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  landingFilter === opt.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleToggleCut}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
              cutSimulated
                ? 'bg-rose-950/50 border-rose-600/70 text-rose-200 hover:bg-rose-950/70'
                : 'bg-slate-950 hover:bg-slate-900 border-slate-700 text-amber-200'
            }`}
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>
              {cutSimulated ? 'Restore Inner-Gulf Cables' : 'Simulate Hormuz Cut + Satcom Failover'}
            </span>
          </button>
        </div>
      </div>

      {cutSimulated && (
        <div className="rounded-lg bg-amber-950/25 border border-amber-700/60 px-3.5 py-2.5 text-xs font-mono text-amber-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <span>
            Strait of Hormuz anchor-drag event simulated: inner-Gulf branches (FALCON Dubai,
            GBICS/FEA inner loop, 2Africa Abu Dhabi) isolated. EVPN-BGP automatically shifted
            high-priority UAE–India flows onto Fujairah Gulf-of-Oman outer-coast fibers (EIG, IMEWE,
            BBG, TGN-Gulf, AAE-1, IEX, SMW6) and engaged OneWeb LEO + O3b mPOWER MEO orbital failover.
          </span>
        </div>
      )}

      {/* Subsea Cable Inventory Table */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
                <th className="py-2.5 px-3 font-semibold">Subsea Cable System</th>
                <th className="py-2.5 px-3 font-semibold">UAE Landing</th>
                <th className="py-2.5 px-3 font-semibold">India Landing</th>
                <th className="py-2.5 px-3 font-semibold text-right">UAE–IN RTT</th>
                <th className="py-2.5 px-3 font-semibold">Capacity &amp; Operators</th>
                <th className="py-2.5 px-3 font-semibold text-right">Path Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredCables.map((cable) => {
                const isDegraded = cutSimulated && cable.hormuzExposed;
                return (
                  <tr
                    key={cable.id}
                    className={
                      isDegraded
                        ? 'bg-rose-950/15 hover:bg-rose-950/25 transition-colors'
                        : 'hover:bg-slate-900/70 transition-colors'
                    }
                  >
                    <td className="py-2.5 px-3 align-top">
                      <div className="font-semibold text-slate-100">{cable.name}</div>
                      <div className="text-[10.5px] text-slate-400 mt-0.5">{cable.notes}</div>
                    </td>
                    <td className="py-2.5 px-3 align-top font-mono text-[11px] text-slate-200 whitespace-nowrap">
                      {cable.uaeLanding}
                    </td>
                    <td className="py-2.5 px-3 align-top font-mono text-[11px] text-cyan-300 whitespace-nowrap">
                      {cable.indiaLanding}
                    </td>
                    <td className="py-2.5 px-3 align-top font-mono text-right tabular-nums whitespace-nowrap">
                      <span className={isDegraded ? 'text-rose-300 font-bold' : 'text-emerald-300 font-semibold'}>
                        {isDegraded ? 'REROUTED' : `${cable.rttMs.toFixed(1)} ms`}
                      </span>
                      <div className="text-[10px] text-slate-500">{cable.lengthKm}</div>
                    </td>
                    <td className="py-2.5 px-3 align-top">
                      <div className="font-mono text-[11px] text-slate-200 font-semibold">
                        {cable.capacity}
                      </div>
                      <div className="text-[10.5px] text-slate-400 mt-0.5">{cable.operators}</div>
                    </td>
                    <td className="py-2.5 px-3 align-top text-right font-mono text-[11px] whitespace-nowrap">
                      {isDegraded ? (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>Cut · Failover</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Active</span>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Multi-Orbit Satcom Failover Possibilities (LEO / MEO / GEO) */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="font-semibold text-slate-200 flex items-center gap-2">
            <Satellite className="w-4 h-4 text-purple-400 shrink-0" />
            <span>UAE ↔ India Multi-Orbit Satcom Failover Resilience (LEO · MEO · GEO)</span>
          </span>
          <span className={cutSimulated ? 'text-cyan-300 font-semibold' : 'text-slate-400'}>
            {cutSimulated ? 'ACTIVE FAILOVER ENGAGED' : 'HOT STANDBY · BGP PRE-PROVISIONED'}
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
          {UAE_INDIA_SATCOM_FALLBACKS.map((sat) => (
            <div
              key={sat.id}
              className={`p-3.5 rounded-lg border space-y-2 transition-colors ${
                cutSimulated
                  ? 'bg-cyan-950/20 border-cyan-600/50'
                  : 'bg-slate-950/70 border-slate-800'
              }`}
            >
              <div className="flex items-center justify-between gap-2 font-mono">
                <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                  <Radio className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span>{sat.constellation}</span>
                </span>
                <span className="text-[10.5px] font-bold text-purple-300">{sat.orbit}</span>
              </div>

              <div className="flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-300">
                <span className="text-cyan-300 font-semibold">{sat.rttMs} ms RTT</span>
                <span aria-hidden="true" className="text-slate-600">
                  ·
                </span>
                <span>{sat.throughput}</span>
              </div>

              <div className="text-[11px] font-mono text-slate-400">{sat.gateways}</div>
              <p className="text-xs text-slate-300 leading-relaxed">{sat.role}</p>

              <div className="pt-1.5 border-t border-slate-800/80 flex items-center gap-1.5 text-[10.5px] font-mono">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span className={cutSimulated ? 'text-cyan-200 font-semibold' : 'text-emerald-300'}>
                  {cutSimulated ? 'Carrying Protected Failover Traffic' : 'ML-KEM-768 Tunnel Armed'}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
