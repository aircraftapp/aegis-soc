import React, { useMemo, useState } from 'react';
import {
  Globe,
  Anchor,
  Radio,
  Server,
  Search,
  ShieldCheck,
  CheckCircle2,
  Layers,
} from 'lucide-react';

type PartnerRole =
  | 'SUBSEA_SYSTEM'
  | 'SUBSEA_OPERATOR'
  | 'TERRESTRIAL_DARK_FIBER'
  | 'COLOCATION_IX'
  | 'CABLE_BUILDER';

type RegionScope = 'EUROPE' | 'TRANSATLANTIC' | 'AMERICAS' | 'APAC' | 'MEA_AFRICA' | 'GLOBAL';

interface GlobalFiberPartner {
  id: string;
  name: string;
  role: PartnerRole;
  region: RegionScope;
  headquarters: string;
  footprintOrRoute: string;
  capacityOrScale: string;
  resiliencyProfile: string;
  keyHubs: string;
}

const GLOBAL_FIBER_AND_SUBSEA_PARTNERS: GlobalFiberPartner[] = [
  // Subsea Cable Systems
  {
    id: 'sys-2africa',
    name: '2Africa Subsea Consortium',
    role: 'SUBSEA_SYSTEM',
    region: 'MEA_AFRICA',
    headquarters: 'Consortium (Orange, Meta, Vodafone, MTN, stc, WIOCC)',
    footprintOrRoute: '45,000 km circumnavigating Africa → Marseille, Genoa, Barcelona, UK, Middle East, India',
    capacityOrScale: '180 Tbps · 16 Fiber Pairs (SDM)',
    resiliencyProfile: 'Buried 50% deeper than legacy cables with dual East/West Africa diversity',
    keyHubs: 'Marseille MRS2, Genoa, Lisbon, Mombasa, Cape Town, Mumbai',
  },
  {
    id: 'sys-marea',
    name: 'MAREA Transatlantic System',
    role: 'SUBSEA_SYSTEM',
    region: 'TRANSATLANTIC',
    headquarters: 'Operated by Telxius (Co-owned Microsoft & Meta)',
    footprintOrRoute: '6,600 km Virginia Beach (USA) ↔ Sopelana / Bilbao (Spain)',
    capacityOrScale: '200 Tbps · 8 Fiber Pairs',
    resiliencyProfile: 'Southern transatlantic path physically avoiding northern UK/NY storm & anchor zones',
    keyHubs: 'Virginia Beach (Ashburn), Bilbao, Madrid, Paris',
  },
  {
    id: 'sys-ellalink',
    name: 'EllaLink Direct EU–LATAM',
    role: 'SUBSEA_SYSTEM',
    region: 'TRANSATLANTIC',
    headquarters: 'Portugal / Ireland',
    footprintOrRoute: '6,000 km Sines (Portugal) & Madrid ↔ Fortaleza & São Paulo (Brazil)',
    capacityOrScale: '100+ Tbps · 4 Fiber Pairs · <60ms RTD',
    resiliencyProfile: 'Sovereign GDPR-aligned EU–LATAM direct route bypassing North American transit',
    keyHubs: 'Sines, Lisbon, Madrid, Marseille, Fortaleza, São Paulo',
  },
  {
    id: 'sys-dunant-amitie',
    name: 'Dunant & Amitié Transatlantic',
    role: 'SUBSEA_SYSTEM',
    region: 'TRANSATLANTIC',
    headquarters: 'Google / Orange / Meta / Microsoft / Aqua Comms',
    footprintOrRoute: '6,600–6,800 km US East Coast ↔ Saint-Hilaire-de-Riez & Le Porge (France) / Bude (UK)',
    capacityOrScale: '250–400 Tbps · 12–16 SDM Fiber Pairs',
    resiliencyProfile: 'Modern high-pair-count SDM transatlantic backbones terminating directly on French Atlantic coast',
    keyHubs: 'Virginia Beach, Lynn (MA), Bordeaux, Paris PA4, London LD8',
  },
  {
    id: 'sys-seamewe6',
    name: 'SEA-ME-WE 6 & BlueMed Corridor',
    role: 'SUBSEA_SYSTEM',
    region: 'APAC',
    headquarters: 'Multi-Carrier Consortium & Sparkle (TIM)',
    footprintOrRoute: '21,700 km Marseille / Genoa ↔ Egypt ↔ Red Sea ↔ Mumbai ↔ Singapore',
    capacityOrScale: '126–240 Tbps · Multi-Branch Mediterranean & Indian Ocean',
    resiliencyProfile: 'Diversifies Europe–Asia traffic across multiple Red Sea terrestrial crossings & Italian landing hubs',
    keyHubs: 'Marseille, Genoa, Palermo, Aqaba, Mumbai, Singapore SG3',
  },
  {
    id: 'sys-pacific',
    name: 'JUPITER, Echo & Bifrost Trans-Pacific',
    role: 'SUBSEA_SYSTEM',
    region: 'APAC',
    headquarters: 'NTT, SoftBank, PCCW, Meta, Google, Keppel',
    footprintOrRoute: '14,500–20,000 km US West Coast ↔ Japan, Guam, Philippines, Indonesia, Singapore',
    capacityOrScale: '60–260 Tbps · Diverse Java Sea & Philippine Sea Paths',
    resiliencyProfile: 'Bifrost & Echo avoid South China Sea seismic & geopolitical chokepoints via Java Sea',
    keyHubs: 'Los Angeles, Tokyo TY2, Guam, Jakarta, Singapore',
  },
  {
    id: 'sys-arcos-gcf',
    name: 'ARCOS-1 & Global Caribbean Fiber (GCF)',
    role: 'SUBSEA_SYSTEM',
    region: 'AMERICAS',
    headquarters: 'Liberty Networks / Orange / Caribbean Carriers',
    footprintOrRoute: '8,600 km Ring: Miami NAP ↔ Guadeloupe, Martinique, Puerto Rico, Colombia, Mexico',
    capacityOrScale: 'Multi-Tbps Self-Healing Subsea Ring',
    resiliencyProfile: 'Bidirectional ring topology keeps French Caribbean OIV nodes online during hurricane cable faults',
    keyHubs: 'Miami (Equinix MI1), Pointe-à-Pitre, Fort-de-France, San Juan',
  },
  // Subsea Operators
  {
    id: 'op-orange',
    name: 'Orange Wholesale & Orange Marine',
    role: 'SUBSEA_OPERATOR',
    region: 'GLOBAL',
    headquarters: 'France (EU)',
    footprintOrRoute: '450,000+ km subsea cable investments across 40+ systems + dedicated cable-repair ship fleet',
    capacityOrScale: 'Tier-1 Global IP (AS 5511) + CLS Landing Party',
    resiliencyProfile: 'Operates sovereign cable-laying & repair vessels (Sophie Germain, Pierre de Fermat) in Atlantic & Med',
    keyHubs: 'Marseille, Penmarch, Saint-Hilaire, Paris, Singapore, Miami',
  },
  {
    id: 'op-sparkle',
    name: 'Sparkle (TIM Group)',
    role: 'SUBSEA_OPERATOR',
    region: 'GLOBAL',
    headquarters: 'Italy (EU)',
    footprintOrRoute: '600,000+ km fiber network spanning Mediterranean (BlueMed), Europe, Americas (Seaborn/Curie), & Middle East',
    capacityOrScale: 'Tier-1 Seabone (AS 6762) · Genoa & Sicily Hubs',
    resiliencyProfile: 'Positions Genoa & Palermo as neutral Mediterranean subsea gateways alternative to Marseille',
    keyHubs: 'Genoa, Palermo, Milan, Athens, Chania, São Paulo',
  },
  {
    id: 'op-telxius',
    name: 'Telxius (Telefónica)',
    role: 'SUBSEA_OPERATOR',
    region: 'AMERICAS',
    headquarters: 'Spain (EU)',
    footprintOrRoute: '100,000+ km high-capacity subsea network (MAREA, BRUSA, SAm-1, Tikal, Firmina)',
    capacityOrScale: 'Ultra-low latency US–Europe & US–LATAM Mesh',
    resiliencyProfile: 'Ring-protected Derio/Bilbao, Ashburn, Jacksonville, Rio, and Valparaíso landing stations',
    keyHubs: 'Bilbao, Madrid, Virginia Beach, Miami, Rio de Janeiro',
  },
  {
    id: 'op-tata-ntt',
    name: 'Tata Communications & NTT Global',
    role: 'SUBSEA_OPERATOR',
    region: 'APAC',
    headquarters: 'India / Japan',
    footprintOrRoute: 'Wholly-owned global subsea ring (TGN-Atlantic, TGN-Pacific, TGN-Eurasia, ASE, PC-1)',
    capacityOrScale: 'Carries ~30% of global internet routes across 190+ countries',
    resiliencyProfile: 'End-to-end 360-degree circumnavigation allows East or West rerouting around Suez/Red Sea faults',
    keyHubs: 'Mumbai, Chennai, Singapore, Tokyo, London, New York',
  },
  // Terrestrial Dark Fiber Partners
  {
    id: 'df-eurofiber',
    name: 'Eurofiber',
    role: 'TERRESTRIAL_DARK_FIBER',
    region: 'EUROPE',
    headquarters: 'Netherlands (EU)',
    footprintOrRoute: '70,500+ km open-access terrestrial Dark Fiber across Benelux, France, and Germany',
    capacityOrScale: 'Dedicated unlit fiber pairs & DWDM λ wavelengths',
    resiliencyProfile: 'Mesh-redundant metro & national ducts directly feeding Equinix AM5, PA4, and FR5',
    keyHubs: 'Amsterdam, Brussels, Lille, Paris, Frankfurt',
  },
  {
    id: 'df-zayo',
    name: 'Zayo Group',
    role: 'TERRESTRIAL_DARK_FIBER',
    region: 'GLOBAL',
    headquarters: 'USA / Europe',
    footprintOrRoute: '230,000+ route km terrestrial Dark Fiber across North America & Western Europe + Zeus subsea',
    capacityOrScale: '400G Waves, Dedicated Dark Fiber & CLS Backhaul',
    resiliencyProfile: 'High-count diverse metro rings linking Ashburn, NY, London, Paris, Frankfurt, and Zurich',
    keyHubs: 'Ashburn, New York, London, Paris, Frankfurt, Zurich',
  },
  {
    id: 'df-colt',
    name: 'Colt Technology Services',
    role: 'TERRESTRIAL_DARK_FIBER',
    region: 'EUROPE',
    headquarters: 'UK / Europe / APAC',
    footprintOrRoute: 'Pan-European, UK, and Tokyo/Singapore ultra-low-latency IQ Network & Dark Fiber',
    capacityOrScale: '1,100+ On-Net Data Centers · QKD-Ready Metro Rings',
    resiliencyProfile: 'Financial-grade diverse fiber rings validated with commercial QKD & DWDM encryption trials',
    keyHubs: 'London, Frankfurt, Paris, Zurich, Milan, Tokyo, Singapore',
  },
  {
    id: 'df-eunetworks-exa',
    name: 'euNetworks, EXA Infrastructure & GasLINE',
    role: 'TERRESTRIAL_DARK_FIBER',
    region: 'EUROPE',
    headquarters: 'UK / Germany (EU)',
    footprintOrRoute: '150,000+ km long-haul European duct routes, utility-corridor fiber (GasLINE), & 14 transatlantic crossings',
    capacityOrScale: 'Ultra-low-loss G.654.E fiber for 800G DWDM',
    resiliencyProfile: 'GasLINE runs along buried high-pressure gas pipelines, providing physical route diversity away from highways/rail',
    keyHubs: 'Frankfurt, Munich, Zurich, Milan, Marseille, Dublin, Amsterdam',
  },
  // Colocation & IX Hubs
  {
    id: 'ix-equinix',
    name: 'Equinix IBX & Equinix Fabric',
    role: 'COLOCATION_IX',
    region: 'GLOBAL',
    headquarters: 'USA / Global (260+ IBX Facilities)',
    footprintOrRoute: 'Carrier-neutral meet-me rooms across 70+ metros (PA4, FR5, AM5, LD8, ZH4, MI1, SG3, TY2)',
    capacityOrScale: '470,000+ physical cross-connects & software-defined DCI',
    resiliencyProfile: 'Dual diverse building fiber entry vaults (POE-A / POE-B) with direct subsea & cloud on-ramps',
    keyHubs: 'Paris PA4, Frankfurt FR5, Zurich ZH4, Miami MI1, Singapore SG3',
  },
  {
    id: 'ix-digital-realty',
    name: 'Digital Realty / Interxion & DE-CIX',
    role: 'COLOCATION_IX',
    region: 'EUROPE',
    headquarters: 'Global / Germany / France',
    footprintOrRoute: 'Marseille MRS1–MRS4 (16+ subsea cables), Frankfurt FRA Campus (DE-CIX >16 Tbps peak), Paris PAR',
    capacityOrScale: 'Europe’s #1 Mediterranean Subsea Interconnection Campus',
    resiliencyProfile: 'Direct dark-fiber cross-connects from 2Africa, SEA-ME-WE, and PEACE right into European clouds',
    keyHubs: 'Marseille MRS2, Frankfurt FRA14, Amsterdam, Madrid, Athens',
  },
  // Turnkey Subsea Builders
  {
    id: 'bld-asn-subcom',
    name: 'Alcatel Submarine Networks (ASN), SubCom & NEC',
    role: 'CABLE_BUILDER',
    region: 'GLOBAL',
    headquarters: 'France (ASN) · USA (SubCom) · Japan (NEC)',
    footprintOrRoute: 'Design, armor, manufacture, and lay >85% of the world’s transoceanic optical repeaters & cables',
    capacityOrScale: '24+ Fiber Pair Open-Cable SDM Systems · 8,000m Depth Rating',
    resiliencyProfile: 'ASN (French State-backed sovereign asset) builds 2Africa & transatlantic open-cable systems with optical monitoring (DAS/BOTDR)',
    keyHubs: 'Calais (FR), Newington (US), Yokohama (JP)',
  },
];

export const GlobalFiberSubseaPartnersDirectory: React.FC = () => {
  const [roleFilter, setRoleFilter] = useState<'ALL' | PartnerRole>('ALL');
  const [regionFilter, setRegionFilter] = useState<'ALL' | RegionScope>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const filteredPartners = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return GLOBAL_FIBER_AND_SUBSEA_PARTNERS.filter((p) => {
      if (roleFilter !== 'ALL' && p.role !== roleFilter) return false;
      if (regionFilter !== 'ALL' && p.region !== regionFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.footprintOrRoute.toLowerCase().includes(q) ||
        p.keyHubs.toLowerCase().includes(q) ||
        p.headquarters.toLowerCase().includes(q)
      );
    });
  }, [roleFilter, regionFilter, searchQuery]);

  const getRoleMeta = (role: PartnerRole) => {
    switch (role) {
      case 'SUBSEA_SYSTEM':
        return { label: 'Subsea Cable System', color: 'text-cyan-400', Icon: Anchor };
      case 'SUBSEA_OPERATOR':
        return { label: 'Subsea Operator / Tier-1', color: 'text-emerald-400', Icon: Globe };
      case 'TERRESTRIAL_DARK_FIBER':
        return { label: 'Terrestrial Dark Fiber', color: 'text-purple-400', Icon: Radio };
      case 'COLOCATION_IX':
        return { label: 'Meet-Me Colocation / IX', color: 'text-amber-400', Icon: Server };
      case 'CABLE_BUILDER':
        return { label: 'Turnkey Cable Manufacturer', color: 'text-sky-400', Icon: Layers };
    }
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Globe className="w-4 h-4 shrink-0" />
            <span>Worldwide Physical Layer Intelligence · Subsea Consortia, Dark Fiber &amp; Builders</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Global Subsea Cable &amp; Terrestrial Dark Fiber Partner Directory
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Researched global directory of subsea cable consortia, wholesale landing operators, terrestrial Dark Fiber duct owners, carrier-neutral meet-me hubs, and turnkey marine cable manufacturers for DORA/NIS2 route-diversity engineering.
          </p>
        </div>
        <div className="text-xs font-mono text-slate-300 tabular-nums shrink-0">
          {filteredPartners.length} / {GLOBAL_FIBER_AND_SUBSEA_PARTNERS.length} Global Entities
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'ALL', label: 'All Layers' },
                { id: 'SUBSEA_SYSTEM', label: 'Subsea Cables' },
                { id: 'SUBSEA_OPERATOR', label: 'Operators' },
                { id: 'TERRESTRIAL_DARK_FIBER', label: 'Dark Fiber' },
                { id: 'COLOCATION_IX', label: 'Colocation / IX' },
                { id: 'CABLE_BUILDER', label: 'Builders' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setRoleFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  roleFilter === tab.id
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter by global region"
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value as 'ALL' | RegionScope)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Regions</option>
            <option value="EUROPE">Europe</option>
            <option value="TRANSATLANTIC">Transatlantic</option>
            <option value="AMERICAS">Americas &amp; Caribbean</option>
            <option value="APAC">Asia-Pacific (APAC)</option>
            <option value="MEA_AFRICA">Middle East &amp; Africa</option>
            <option value="GLOBAL">Global Backbone</option>
          </select>
        </div>

        <div className="relative w-full xl:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search cable, carrier, landing hub..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Researched Global Directory Grid */}
      {filteredPartners.length === 0 ? (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-8 text-center text-xs text-slate-400">
          No fiber or subsea partners match the current filter criteria.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {filteredPartners.map((partner) => {
            const meta = getRoleMeta(partner.role);
            const RoleIcon = meta.Icon;
            return (
              <article
                key={partner.id}
                className="bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className={`inline-flex items-center gap-1.5 font-semibold ${meta.color}`}>
                      <RoleIcon className="w-3.5 h-3.5 shrink-0" />
                      <span>{meta.label}</span>
                    </span>
                    <span className="text-slate-500">{partner.region.replace('_', ' / ')}</span>
                  </div>

                  <div>
                    <h3 className="text-sm font-bold text-slate-100">{partner.name}</h3>
                    <div className="text-[11px] text-slate-400 mt-0.5">{partner.headquarters}</div>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">{partner.footprintOrRoute}</p>

                  <div className="text-[11px] font-mono text-cyan-300 tabular-nums">
                    {partner.capacityOrScale}
                  </div>
                </div>

                <div className="pt-2.5 border-t border-slate-800/80 space-y-1.5 text-[11px]">
                  <div className="flex items-start gap-1.5 text-slate-300">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    <span className="leading-snug">{partner.resiliencyProfile}</span>
                  </div>
                  <div className="text-slate-500 font-mono">
                    Key Hubs: <span className="text-slate-400">{partner.keyHubs}</span>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* End-to-End Physical Diversity Chain Reminder */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5">
        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          <strong className="text-slate-100">DORA &amp; NIS2 Physical Diversity Rule:</strong> Pair two geographically separate subsea landing stations (e.g., Marseille MRS2 via Orange/2Africa + Genoa via Sparkle/BlueMed, or Bilbao MAREA + Saint-Hilaire Dunant) with non-overlapping terrestrial Dark Fiber carriers (e.g., Eurofiber North + GasLINE/EXA South) terminating in dual Building Entry Vaults (POE-A / POE-B).
        </p>
      </div>
    </section>
  );
};
