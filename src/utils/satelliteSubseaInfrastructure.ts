// ============================================================================
// Global Satellite Orbit & Submarine Fiber Infrastructure Database
// Integrated with CISA, NSA, and ESA Aerospace Cyber Resilience Standards
// ============================================================================

export interface SubmarineCable {
  id: string;
  name: string;
  capacityTbps: number;
  lengthKm: number;
  rfsYear: number;
  owners: string[];
  chokepoints: string[];
  strategicRisk: 'CRITICAL' | 'HIGH' | 'ELEVATED';
  landingStations: {
    city: string;
    country: string;
    countryCode: string;
    lat: number;
    lng: number;
  }[];
  // Coordinates representing the cable path across oceans
  path: [number, number][]; // [lng, lat] pairs
  vulnerabilities: string[];
}

export interface SatelliteAsset {
  id: string;
  name: string;
  constellation: 'Starlink' | 'Iridium NEXT' | 'Viasat-3' | 'GPS Block III' | 'Galileo' | 'O3b mPOWER';
  orbitType: 'LEO' | 'MEO' | 'GEO';
  altitudeKm: number;
  inclinationDeg: number;
  speedKmh: number;
  frequencyBands: string[];
  primaryMission: string;
  threatLevel: 'CRITICAL' | 'HIGH' | 'NOMINAL';
  activeVulnerabilities: SatelliteVulnerability[];
  // Initial orbital angle for 3D animation
  initialTheta: number;
  orbitRadiusRatio: number; // Ratio relative to Earth radius in Three.js
  colorHex: string;
  downlinkTarget: { city: string; lat: number; lng: number };
}

export interface SatelliteVulnerability {
  id: string;
  title: string;
  cveOrReference: string;
  mitreSpaceTactic: string;
  mitreTechniqueId: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  attackVector: 'Space Segment' | 'Ground Control Teleport' | 'User Terminal (VSAT)' | 'RF Link / Downlink';
  description: string;
  realWorldPrecedent: string;
  socMitigation: string;
}

export interface CriticalInfrastructureNode {
  id: string;
  name: string;
  facility: string;
  facilityType: 'Tier 4 Hyperscale IXP' | 'Submarine Cable Landing Station' | 'Satellite Earth Teleport' | 'Power Grid SCADA Nexus' | 'Financial BGP Core';
  city: string;
  country: string;
  countryCode: string;
  lat: number;
  lng: number;
  bgpAsn: string;
  peakThroughputTbps: number;
  connectedCables: string[];
  anomalyDelta: number;
  threatLevel: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'NOMINAL';
  activeAttacks: string[];
  ztnaEnforced: boolean;
  telemetrySource: string;
}

export interface SatelliteVulnerabilityZone {
  id: string;
  name: string;
  region: string;
  country: string;
  countryCode: string;
  lat: number;
  lng: number;
  radiusKm: number;
  interferenceType: 'GPS/GNSS Meaconing Spoofing' | 'High-Power Ka/Ku Chirp Jamming' | 'Downlink Transponder Saturation' | 'TT&C Ground Link Disruption' | 'Optical Laser Crosslink Blindness';
  affectedConstellations: string[];
  severity: 'CRITICAL' | 'HIGH' | 'ELEVATED';
  intensityDbmPerHz: number;
  targetedCriticalNodes: string[];
  correlatedTelemetryImpact: string;
  activeEmittersCount: number;
  reportedSince: string;
  mitigationRecommendation: string;
}


// ----------------------------------------------------------------------------
// 1. Authoritative Global Submarine Fiber Optic Cables
// ----------------------------------------------------------------------------
export const GLOBAL_SUBSEA_CABLES: SubmarineCable[] = [
  {
    id: 'CABLE-MAREA',
    name: 'MAREA Transatlantic Cable',
    capacityTbps: 224,
    lengthKm: 6605,
    rfsYear: 2018,
    owners: ['Microsoft', 'Meta', 'Telxius'],
    chokepoints: ['Bay of Biscay continental shelf', 'Mid-Atlantic Trench'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'Virginia Beach', country: 'United States', countryCode: 'US', lat: 36.8529, lng: -75.9780 },
      { city: 'Bilbao (Sopelana)', country: 'Spain', countryCode: 'ES', lat: 43.3820, lng: -2.9817 }
    ],
    path: [
      [-75.9780, 36.8529],
      [-65.2000, 38.5000],
      [-48.1000, 41.2000],
      [-32.5000, 42.8000],
      [-18.4000, 43.9000],
      [-9.8000, 44.1000],
      [-2.9817, 43.3820]
    ],
    vulnerabilities: [
      'Physical seabed tampering via ROV deep-sea optical splitter taps',
      'Terrestrial beach manhole fiber splicing disruption',
      'BGP prefix hijacking at Sopelana backhaul interconnect'
    ]
  },
  {
    id: 'CABLE-SMW6',
    name: 'SEA-ME-WE 6 (Southeast Asia-Middle East-Western Europe 6)',
    capacityTbps: 126,
    lengthKm: 21700,
    rfsYear: 2025,
    owners: ['Orange', 'Singtel', 'Telecom Egypt', 'Bharti Airtel', 'Microsoft'],
    chokepoints: ['Strait of Malacca', 'Bab-el-Mandeb', 'Suez Canal / Egypt Terrestrial Cut'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'Marseille', country: 'France', countryCode: 'FR', lat: 43.2965, lng: 5.3698 },
      { city: 'Port Said', country: 'Egypt', countryCode: 'EG', lat: 31.2653, lng: 32.3019 },
      { city: 'Djibouti City', country: 'Djibouti', countryCode: 'DJ', lat: 11.5721, lng: 43.1456 },
      { city: 'Mumbai', country: 'India', countryCode: 'IN', lat: 19.0760, lng: 72.8777 },
      { city: 'Tuas', country: 'Singapore', countryCode: 'SG', lat: 1.3200, lng: 103.6500 }
    ],
    path: [
      [5.3698, 43.2965],
      [14.2000, 37.5000],
      [24.5000, 34.0000],
      [32.3019, 31.2653],
      [34.1000, 26.5000],
      [40.2000, 18.0000],
      [43.1456, 11.5721],
      [55.8000, 14.2000],
      [68.5000, 17.5000],
      [72.8777, 19.0760],
      [80.1000, 10.2000],
      [95.4000, 5.8000],
      [103.6500, 1.3200]
    ],
    vulnerabilities: [
      'Single Point of Failure (SPOF) across Sinai and Suez terrestrial fiber canal corridors',
      'Commercial anchor drags in shallow Red Sea choke points',
      'Targeted State-sponsored DDoS against Alexandria teleport landing gateway'
    ]
  },
  {
    id: 'CABLE-ELLALINK',
    name: 'EllaLink Transatlantic',
    capacityTbps: 100,
    lengthKm: 9300,
    rfsYear: 2021,
    owners: ['EllaLink', 'Alcatel Submarine Networks'],
    chokepoints: ['Cape Verde maritime corridor', 'Canary Abyssal Plain'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Sines', country: 'Portugal', countryCode: 'PT', lat: 37.9560, lng: -8.8698 },
      { city: 'Praia', country: 'Cape Verde', countryCode: 'CV', lat: 14.9330, lng: -23.5133 },
      { city: 'Fortaleza', country: 'Brazil', countryCode: 'BR', lat: -3.7319, lng: -38.5267 }
    ],
    path: [
      [-8.8698, 37.9560],
      [-15.2000, 28.5000],
      [-23.5133, 14.9330],
      [-32.0000, 2.0000],
      [-38.5267, -3.7319]
    ],
    vulnerabilities: [
      'South America-Europe latency arbitrage manipulation via routing interception',
      'Landing station SCADA power feed disruption at Sines datacenter cluster'
    ]
  },
  {
    id: 'CABLE-PC1',
    name: 'PC-1 (Pacific Crossing-1)',
    capacityTbps: 84,
    lengthKm: 21000,
    rfsYear: 2001,
    owners: ['NTT Communications', 'Lumen Technologies'],
    chokepoints: ['Aleutian Trench subduction zone', 'Japan Trench seismic fault'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'Grover Beach', country: 'United States', countryCode: 'US', lat: 35.1216, lng: -120.6213 },
      { city: 'Mukilteo', country: 'United States', countryCode: 'US', lat: 47.9445, lng: -122.3046 },
      { city: 'Ajigaura', country: 'Japan', countryCode: 'JP', lat: 36.3770, lng: 140.5980 },
      { city: 'Shima', country: 'Japan', countryCode: 'JP', lat: 34.3330, lng: 136.8330 }
    ],
    path: [
      [-120.6213, 35.1216],
      [-135.0000, 39.0000],
      [-155.0000, 44.0000],
      [-178.0000, 46.5000],
      [162.0000, 44.0000],
      [148.0000, 39.0000],
      [140.5980, 36.3770]
    ],
    vulnerabilities: [
      'Subsea tectonic severance in high-seismic fault rings',
      'State-backed autonomous submarine reconnaissance of transpacific repeaters',
      'BGP route poisoning targeting trans-Pacific low-latency financial feeds'
    ]
  },
  {
    id: 'CABLE-GRACE-HOPPER',
    name: 'Grace Hopper Submarine Cable',
    capacityTbps: 350,
    lengthKm: 6250,
    rfsYear: 2022,
    owners: ['Google Cloud'],
    chokepoints: ['English Channel entrance', 'Biscay shelf'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'New York (Bellport)', country: 'United States', countryCode: 'US', lat: 40.7589, lng: -72.9398 },
      { city: 'Bude (Cornwall)', country: 'United Kingdom', countryCode: 'GB', lat: 50.8266, lng: -4.5437 },
      { city: 'Bilbao', country: 'Spain', countryCode: 'ES', lat: 43.3820, lng: -2.9817 }
    ],
    path: [
      [-72.9398, 40.7589],
      [-58.0000, 42.0000],
      [-38.0000, 46.5000],
      [-18.0000, 49.0000],
      [-4.5437, 50.8266]
    ],
    vulnerabilities: [
      'Optical switching wavelength routing injection attacks',
      'High-bandwidth denial of service targeting transatlantic SDN fabric controller'
    ]
  },
  {
    id: 'CABLE-SOUTHERN-CROSS',
    name: 'Southern Cross NEXT',
    capacityTbps: 72,
    lengthKm: 15840,
    rfsYear: 2022,
    owners: ['Southern Cross Cables', 'Spark NZ', 'Telstra', 'Singtel'],
    chokepoints: ['Tasman Sea deeps', 'Fiji coral reef passage'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Sydney (Alexandria)', country: 'Australia', countryCode: 'AU', lat: -33.9080, lng: 151.1960 },
      { city: 'Auckland (Takapuna)', country: 'New Zealand', countryCode: 'NZ', lat: -36.7880, lng: 174.7730 },
      { city: 'Suva', country: 'Fiji', countryCode: 'FJ', lat: -18.1416, lng: 178.4419 },
      { city: 'Los Angeles (Hermosa Beach)', country: 'United States', countryCode: 'US', lat: 33.8622, lng: -118.3995 }
    ],
    path: [
      [151.1960, -33.9080],
      [162.0000, -35.0000],
      [174.7730, -36.7880],
      [178.4419, -18.1416],
      [-160.0000, -2.0000],
      [-135.0000, 18.0000],
      [-118.3995, 33.8622]
    ],
    vulnerabilities: [
      'Australasia isolation risk during dual trans-Pacific submarine severed line events',
      'Border gateway protocol hijacks on Oceanic transshipment teleports'
    ]
  },
  {
    id: 'CABLE-GCF',
    name: 'Global Caribbean Fiber (GCN / GCF)',
    capacityTbps: 48,
    lengthKm: 4200,
    rfsYear: 2006,
    owners: ['Loret Group', 'Global Caribbean Network', 'Orange Wholesale'],
    chokepoints: ['Mona Passage (Puerto Rico Trench)', 'Anegada Passage', 'Miami Shelf Approach'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'Pointe-à-Pitre (Jarry)', country: 'Guadeloupe (France / EU)', countryCode: 'GP', lat: 16.2415, lng: -61.5331 },
      { city: 'Marigot / St. Martin', country: 'Saint Martin (France / EU)', countryCode: 'MF', lat: 18.0675, lng: -63.0825 },
      { city: 'St. Croix', country: 'US Virgin Islands', countryCode: 'VI', lat: 17.7275, lng: -64.7470 },
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Miami (NAP of the Americas)', country: 'United States', countryCode: 'US', lat: 25.7824, lng: -80.1936 }
    ],
    path: [
      [-61.5331, 16.2415],
      [-63.0825, 18.0675],
      [-64.7470, 17.7275],
      [-66.1057, 18.4655],
      [-71.2000, 20.6000],
      [-76.4000, 23.4000],
      [-80.1936, 25.7824]
    ],
    vulnerabilities: [
      'Direct sovereign EU Outermost Region (Guadeloupe/Martinique) to US NAP of the Americas lifeline',
      'Hurricane storm-surge beach manhole flooding across Lesser Antilles landings',
      'Puerto Rico Trench tectonic shear and shallow-water anchor drag in Anegada Passage'
    ]
  },
  {
    id: 'CABLE-SCF',
    name: 'Southern Caribbean Fiber (SCF)',
    capacityTbps: 36,
    lengthKm: 3000,
    rfsYear: 2006,
    owners: ['Digicel', 'Loret Group', 'Orange Caraïbe'],
    chokepoints: ['Lesser Antilles Volcanic Arc', 'Martinique Channel', 'Dragon’s Mouth Strait'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Philipsburg / St. Maarten', country: 'Sint Maarten', countryCode: 'SX', lat: 18.0260, lng: -63.0458 },
      { city: 'St. John’s', country: 'Antigua and Barbuda', countryCode: 'AG', lat: 17.1274, lng: -61.8468 },
      { city: 'Pointe-à-Pitre', country: 'Guadeloupe (France / EU)', countryCode: 'GP', lat: 16.2415, lng: -61.5331 },
      { city: 'Fort-de-France', country: 'Martinique (France / EU)', countryCode: 'MQ', lat: 14.6161, lng: -61.0588 },
      { city: 'Castries', country: 'Saint Lucia', countryCode: 'LC', lat: 14.0101, lng: -60.9875 },
      { city: 'Bridgetown', country: 'Barbados', countryCode: 'BB', lat: 13.0969, lng: -59.6145 },
      { city: 'St. George’s', country: 'Grenada', countryCode: 'GD', lat: 12.0561, lng: -61.7488 },
      { city: 'Port of Spain', country: 'Trinidad and Tobago', countryCode: 'TT', lat: 10.6596, lng: -61.5086 }
    ],
    path: [
      [-66.1057, 18.4655],
      [-63.0458, 18.0260],
      [-61.8468, 17.1274],
      [-61.5331, 16.2415],
      [-61.0588, 14.6161],
      [-60.9875, 14.0101],
      [-59.6145, 13.0969],
      [-61.7488, 12.0561],
      [-61.5086, 10.6596]
    ],
    vulnerabilities: [
      'Submarine volcanic instability near Kick ’em Jenny seamount north of Grenada',
      'Cascading Eastern Caribbean island isolation if dual Guadeloupe–Martinique spurs sever',
      'BGP transit hijacking across regional financial and energy telemetry rings'
    ]
  },
  {
    id: 'CABLE-ARCOS1',
    name: 'ARCOS-1 (Americas Region Caribbean Optical-Ring System)',
    capacityTbps: 42,
    lengthKm: 8600,
    rfsYear: 2001,
    owners: ['Liberty Networks (C&W)', 'AT&T', 'Claro', 'Telmex'],
    chokepoints: ['Straits of Florida', 'Windward Passage', 'Panama Caribbean Approach'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'North Miami Beach (NAP MI1)', country: 'United States', countryCode: 'US', lat: 25.9331, lng: -80.1228 },
      { city: 'Nassau', country: 'Bahamas', countryCode: 'BS', lat: 25.0443, lng: -77.3504 },
      { city: 'Puerto Plata', country: 'Dominican Republic', countryCode: 'DO', lat: 19.7934, lng: -70.6884 },
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Willemstad', country: 'Curaçao (NL)', countryCode: 'CW', lat: 12.1224, lng: -68.8824 },
      { city: 'Cartagena', country: 'Colombia', countryCode: 'CO', lat: 10.3910, lng: -75.4794 },
      { city: 'Maria Chiquita (Colón)', country: 'Panama', countryCode: 'PA', lat: 9.4394, lng: -79.7547 },
      { city: 'Cancún', country: 'Mexico', countryCode: 'MX', lat: 21.1619, lng: -86.8515 }
    ],
    path: [
      [-80.1228, 25.9331],
      [-77.3504, 25.0443],
      [-70.6884, 19.7934],
      [-66.1057, 18.4655],
      [-68.8824, 12.1224],
      [-75.4794, 10.3910],
      [-79.7547, 9.4394],
      [-86.8515, 21.1619],
      [-80.1228, 25.9331]
    ],
    vulnerabilities: [
      '24-landing closed Caribbean optical ring anchored directly at NAP of the Americas (Miami)',
      'Heavy commercial vessel anchoring in Straits of Florida and Colón Canal approaches',
      'Legacy DWDM repeater power-feed monitoring susceptible to out-of-band probing'
    ]
  },
  {
    id: 'CABLE-AMX1',
    name: 'AMX-1 (América Móvil Subsea — NAP of the Americas)',
    capacityTbps: 80,
    lengthKm: 17800,
    rfsYear: 2014,
    owners: ['América Móvil', 'Telxius'],
    chokepoints: ['Yucatán Channel', 'Straits of Florida', 'Northeast Brazil Shelf'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Miami (NAP MI1) / Jacksonville', country: 'United States', countryCode: 'US', lat: 25.7824, lng: -80.1936 },
      { city: 'Cancún', country: 'Mexico', countryCode: 'MX', lat: 21.1619, lng: -86.8515 },
      { city: 'Cartagena', country: 'Colombia', countryCode: 'CO', lat: 10.3910, lng: -75.4794 },
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Fortaleza', country: 'Brazil', countryCode: 'BR', lat: -3.7319, lng: -38.5267 },
      { city: 'Rio de Janeiro', country: 'Brazil', countryCode: 'BR', lat: -22.9068, lng: -43.1729 }
    ],
    path: [
      [-80.1936, 25.7824],
      [-86.8515, 21.1619],
      [-75.4794, 10.3910],
      [-66.1057, 18.4655],
      [-51.0000, 8.2000],
      [-38.5267, -3.7319],
      [-43.1729, -22.9068]
    ],
    vulnerabilities: [
      'High-capacity US–Caribbean–Brazil trunk converging at Equinix MI1 NAP of the Americas',
      'Fortaleza landing station corridor congestion linking AMX-1, Monet, SAm-1, and EllaLink'
    ]
  },
  {
    id: 'CABLE-SAM1',
    name: 'SAm-1 (South America-1 — NAP of the Americas Ring)',
    capacityTbps: 64,
    lengthKm: 25000,
    rfsYear: 2001,
    owners: ['Telxius (Telefónica)'],
    chokepoints: ['Boca Raton / Miami NAP Corridor', 'Panama Isthmus', 'Andean Subduction Margin'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'Boca Raton / Miami NAP', country: 'United States', countryCode: 'US', lat: 26.3683, lng: -80.0700 },
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Fortaleza', country: 'Brazil', countryCode: 'BR', lat: -3.7319, lng: -38.5267 },
      { city: 'Rio de Janeiro', country: 'Brazil', countryCode: 'BR', lat: -22.9068, lng: -43.1729 },
      { city: 'Las Toninas', country: 'Argentina', countryCode: 'AR', lat: -36.4767, lng: -56.6967 },
      { city: 'Valparaíso', country: 'Chile', countryCode: 'CL', lat: -33.0472, lng: -71.6127 },
      { city: 'Lurín (Lima)', country: 'Peru', countryCode: 'PE', lat: -12.2736, lng: -76.8711 }
    ],
    path: [
      [-80.0700, 26.3683],
      [-66.1057, 18.4655],
      [-38.5267, -3.7319],
      [-43.1729, -22.9068],
      [-56.6967, -36.4767],
      [-71.6127, -33.0472],
      [-76.8711, -12.2736],
      [-79.9000, 8.9500],
      [-80.0700, 26.3683]
    ],
    vulnerabilities: [
      'Dual-ocean circum-South America ring backhauled into South Florida / NAP of the Americas',
      'Nazca–South American subduction seismicity along Pacific leg (Chile–Peru)'
    ]
  },
  {
    id: 'CABLE-MONET',
    name: 'Monet Subsea Cable (Miami NAP — Brazil)',
    capacityTbps: 64,
    lengthKm: 10556,
    rfsYear: 2017,
    owners: ['Google', 'Algar Telecom', 'Antel', 'Angola Cables'],
    chokepoints: ['Boca Raton / Miami Shelf', 'Fortaleza Optical Nexus'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Boca Raton / Miami NAP', country: 'United States', countryCode: 'US', lat: 26.3683, lng: -80.0700 },
      { city: 'Fortaleza', country: 'Brazil', countryCode: 'BR', lat: -3.7319, lng: -38.5267 },
      { city: 'Praia Grande (São Paulo)', country: 'Brazil', countryCode: 'BR', lat: -24.0058, lng: -46.4028 }
    ],
    path: [
      [-80.0700, 26.3683],
      [-68.5000, 21.0000],
      [-52.0000, 10.5000],
      [-38.5267, -3.7319],
      [-46.4028, -24.0058]
    ],
    vulnerabilities: [
      'Primary low-latency hyperscale trunk linking NAP of the Americas directly to São Paulo IX.br and SACS/EllaLink',
      'Optical branch-unit disruption risk off Fortaleza continental drop-off'
    ]
  },
  {
    id: 'CABLE-PCCS',
    name: 'PCCS (Pacific Caribbean Cable System)',
    capacityTbps: 80,
    lengthKm: 6000,
    rfsYear: 2015,
    owners: ['Telxius', 'Setar', 'UTS', 'Telconet', 'Liberty Networks'],
    chokepoints: ['Florida-Bahamas Channel', 'Mona Passage', 'Panama Canal Zone'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Jacksonville / Miami NAP Backhaul', country: 'United States', countryCode: 'US', lat: 25.7824, lng: -80.1936 },
      { city: 'Tortola', country: 'British Virgin Islands', countryCode: 'VG', lat: 18.4207, lng: -64.6400 },
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Aruba / Curaçao', country: 'Dutch Caribbean', countryCode: 'AW', lat: 12.5211, lng: -69.9683 },
      { city: 'Cartagena', country: 'Colombia', countryCode: 'CO', lat: 10.3910, lng: -75.4794 },
      { city: 'María Chiquita (Panama)', country: 'Panama', countryCode: 'PA', lat: 9.4394, lng: -79.7547 },
      { city: 'Manta', country: 'Ecuador', countryCode: 'EC', lat: -0.9677, lng: -80.7089 }
    ],
    path: [
      [-80.1936, 25.7824],
      [-64.6400, 18.4207],
      [-66.1057, 18.4655],
      [-69.9683, 12.5211],
      [-75.4794, 10.3910],
      [-79.7547, 9.4394],
      [-80.7089, -0.9677]
    ],
    vulnerabilities: [
      'Cross-isthmus Panama terrestrial fiber bottleneck between Caribbean and Pacific landings',
      'BGP route leak sensitivity across multi-consortium Caribbean peering islands'
    ]
  },
  {
    id: 'CABLE-MAYA1',
    name: 'MAYA-1 (NAP of the Americas — Western Caribbean)',
    capacityTbps: 24,
    lengthKm: 4400,
    rfsYear: 2000,
    owners: ['AT&T', 'Liberty Networks', 'Telmex', 'ICE', 'Hondutel'],
    chokepoints: ['Straits of Florida', 'Cayman Trough', 'Yucatán Basin'],
    strategicRisk: 'ELEVATED',
    landingStations: [
      { city: 'Hollywood / Miami NAP', country: 'United States', countryCode: 'US', lat: 26.0112, lng: -80.1495 },
      { city: 'Cancún', country: 'Mexico', countryCode: 'MX', lat: 21.1619, lng: -86.8515 },
      { city: 'Half Moon Bay', country: 'Cayman Islands', countryCode: 'KY', lat: 19.2950, lng: -81.1500 },
      { city: 'Puerto Cortés', country: 'Honduras', countryCode: 'HN', lat: 15.8453, lng: -87.9297 },
      { city: 'Puerto Limón', country: 'Costa Rica', countryCode: 'CR', lat: 9.9907, lng: -83.0360 },
      { city: 'María Chiquita', country: 'Panama', countryCode: 'PA', lat: 9.4394, lng: -79.7547 },
      { city: 'Tolú', country: 'Colombia', countryCode: 'CO', lat: 9.5261, lng: -75.5818 }
    ],
    path: [
      [-80.1495, 26.0112],
      [-86.8515, 21.1619],
      [-81.1500, 19.2950],
      [-87.9297, 15.8453],
      [-83.0360, 9.9907],
      [-79.7547, 9.4394],
      [-75.5818, 9.5261]
    ],
    vulnerabilities: [
      'Aging submarine repeater infrastructure spanning Cayman Trough strike-slip fault',
      'Direct financial clearing link between Miami NAP and Cayman / Central American banks'
    ]
  },
  {
    id: 'CABLE-BRUSA',
    name: 'BRUSA (Virginia — San Juan — Brazil Interconnect)',
    capacityTbps: 138,
    lengthKm: 11000,
    rfsYear: 2018,
    owners: ['Telxius (Telefónica)'],
    chokepoints: ['Puerto Rico Trench', 'Mid-Atlantic Western Basin'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Virginia Beach', country: 'United States', countryCode: 'US', lat: 36.8529, lng: -75.9780 },
      { city: 'San Juan', country: 'Puerto Rico (US)', countryCode: 'PR', lat: 18.4655, lng: -66.1057 },
      { city: 'Fortaleza', country: 'Brazil', countryCode: 'BR', lat: -3.7319, lng: -38.5267 },
      { city: 'Rio de Janeiro', country: 'Brazil', countryCode: 'BR', lat: -22.9068, lng: -43.1729 }
    ],
    path: [
      [-75.9780, 36.8529],
      [-70.8000, 27.5000],
      [-66.1057, 18.4655],
      [-51.5000, 9.0000],
      [-38.5267, -3.7319],
      [-43.1729, -22.9068]
    ],
    vulnerabilities: [
      'Critical diverse bypass to Miami NAP routes linking MAREA (Europe) to Caribbean (GCF/SCF) and South America',
      'San Juan optical cross-connect dependency shared with GCF, SCF, ARCOS-1, AMX-1, and PCCS'
    ]
  },
  {
    id: 'CABLE-DUNANT-EU',
    name: 'Dunant Transatlantic Fiber (Virginia Beach — Saint-Hilaire-de-Riez, France)',
    capacityTbps: 250,
    lengthKm: 6600,
    rfsYear: 2021,
    owners: ['Google', 'Orange (French Landing Partner)'],
    chokepoints: ['Bay of Biscay Continental Shelf', 'Mid-Atlantic Ridge'],
    strategicRisk: 'ELEVATED',
    landingStations: [
      { city: 'Virginia Beach', country: 'United States', countryCode: 'US', lat: 36.8529, lng: -75.9780 },
      { city: 'Saint-Hilaire-de-Riez', country: 'France', countryCode: 'FR', lat: 46.7214, lng: -1.9453 },
      { city: 'Paris (Equinix PA4)', country: 'France', countryCode: 'FR', lat: 48.8943, lng: 2.4021 }
    ],
    path: [
      [-75.9780, 36.8529],
      [-50.2000, 41.8000],
      [-24.6000, 45.4000],
      [-1.9453, 46.7214],
      [2.4021, 48.8943]
    ],
    vulnerabilities: [
      'First long-haul Spatial Division Multiplexing (SDM) 12-fiber-pair transatlantic system feeding Paris & FLAP-D clouds',
      'Terrestrial backhaul from Saint-Hilaire-de-Riez to Equinix PA4 / DATA4 Marcoussis requires dual-path fiber diversity'
    ]
  },
  {
    id: 'CABLE-AMITIE-EU',
    name: 'Amitié Transatlantic System (Boston — Le Porge / Bordeaux & Bude)',
    capacityTbps: 400,
    lengthKm: 6793,
    rfsYear: 2023,
    owners: ['Meta', 'Microsoft', 'Orange', 'Vodafone', 'Amazon'],
    chokepoints: ['Celtic Sea Branching Unit', 'Bay of Biscay Fishing Lanes'],
    strategicRisk: 'ELEVATED',
    landingStations: [
      { city: 'Lynn / Boston', country: 'United States', countryCode: 'US', lat: 42.4668, lng: -70.9495 },
      { city: 'Bude', country: 'United Kingdom', countryCode: 'GB', lat: 50.8266, lng: -4.5437 },
      { city: 'Le Porge (Bordeaux)', country: 'France', countryCode: 'FR', lat: 44.8726, lng: -1.0928 }
    ],
    path: [
      [-70.9495, 42.4668],
      [-45.0000, 46.5000],
      [-14.5000, 48.8000],
      [-4.5437, 50.8266],
      [-1.0928, 44.8726]
    ],
    vulnerabilities: [
      'Ultra-high-capacity 16-fiber-pair transatlantic trunk interconnecting Equinix LD8 London and Paris PA4/DATA4',
      'Shallow continental shelf trawling zones off Brittany and Cornwall'
    ]
  },
  {
    id: 'CABLE-2AFRICA-EU',
    name: '2Africa Subsea Ring (Marseille — Barcelona — Lisbon — Bude)',
    capacityTbps: 180,
    lengthKm: 45000,
    rfsYear: 2024,
    owners: ['Orange', 'Meta', 'Vodafone', 'China Mobile International', 'MTN', 'Telecom Egypt'],
    chokepoints: ['Strait of Gibraltar', 'Suez Corridor', 'Marseille Mediterranean Approach'],
    strategicRisk: 'HIGH',
    landingStations: [
      { city: 'Marseille (Interxion MRS1/2)', country: 'France', countryCode: 'FR', lat: 43.3145, lng: 5.3698 },
      { city: 'Barcelona', country: 'Spain', countryCode: 'ES', lat: 41.3874, lng: 2.1686 },
      { city: 'Carcavelos (Lisbon)', country: 'Portugal', countryCode: 'PT', lat: 38.6855, lng: -9.3358 },
      { city: 'Bude', country: 'United Kingdom', countryCode: 'GB', lat: 50.8266, lng: -4.5437 }
    ],
    path: [
      [5.3698, 43.3145],
      [2.1686, 41.3874],
      [-5.3500, 36.0000],
      [-9.3358, 38.6855],
      [-4.5437, 50.8266]
    ],
    vulnerabilities: [
      'Primary EMEA subsea artery terminating directly into Digital Realty Interxion MRS1/MRS2 carrier-neutral hub',
      'Strait of Gibraltar and Red Sea anchor-drag exposure requiring automatic BGP rerouting'
    ]
  },
  {
    id: 'CABLE-PEACE-EU',
    name: 'PEACE Cable (Marseille — Mediterranean — East Africa — Asia Express)',
    capacityTbps: 192,
    lengthKm: 15000,
    rfsYear: 2022,
    owners: ['PEACE Cable International', 'Orange (Marseille Landing)'],
    chokepoints: ['Bab-el-Mandeb', 'Suez Canal Terrestrial Crossing', 'Marseille Gulf'],
    strategicRisk: 'CRITICAL',
    landingStations: [
      { city: 'Marseille (MRS2)', country: 'France', countryCode: 'FR', lat: 43.3145, lng: 5.3698 },
      { city: 'Abu Talat', country: 'Egypt', countryCode: 'EG', lat: 31.0694, lng: 29.7011 },
      { city: 'Mombasa', country: 'Kenya', countryCode: 'KE', lat: -4.0435, lng: 39.6682 },
      { city: 'Karachi', country: 'Pakistan', countryCode: 'PK', lat: 24.8607, lng: 67.0011 }
    ],
    path: [
      [5.3698, 43.3145],
      [15.2000, 36.4000],
      [29.7011, 31.0694],
      [43.1000, 12.6000],
      [67.0011, 24.8607]
    ],
    vulnerabilities: [
      'Shortest low-latency express route from Marseille France-IX into Indian Ocean markets; exposed to Red Sea geopolitical risk'
    ]
  },
  {
    id: 'CABLE-FLAPD-TERRESTRIAL',
    name: 'FLAP-D Sovereign Terrestrial Fiber Ring (Frankfurt — Amsterdam — London — Paris — Marseille)',
    capacityTbps: 480,
    lengthKm: 3200,
    rfsYear: 2025,
    owners: ['Orange Wholesale', 'Colt Technology Services', 'euNetworks', 'Zayo Europe'],
    chokepoints: ['Channel Tunnel Optical Crossing', 'Rhine-Main Corridor', 'Rhône Valley Backbone'],
    strategicRisk: 'ELEVATED',
    landingStations: [
      { city: 'Frankfurt (Equinix FR5 / DE-CIX)', country: 'Germany', countryCode: 'DE', lat: 50.1109, lng: 8.6821 },
      { city: 'Amsterdam (Equinix AM5 / AMS-IX)', country: 'Netherlands', countryCode: 'NL', lat: 52.3676, lng: 4.9041 },
      { city: 'London (Equinix LD8 / LINX)', country: 'United Kingdom', countryCode: 'GB', lat: 51.5072, lng: -0.0176 },
      { city: 'Paris (Equinix PA4 & DATA4)', country: 'France', countryCode: 'FR', lat: 48.8943, lng: 2.4021 },
      { city: 'Marseille (Interxion MRS1/2)', country: 'France', countryCode: 'FR', lat: 43.3145, lng: 5.3698 }
    ],
    path: [
      [8.6821, 50.1109],
      [4.9041, 52.3676],
      [-0.0176, 51.5072],
      [2.4021, 48.8943],
      [5.3698, 43.3145],
      [8.6821, 50.1109]
    ],
    vulnerabilities: [
      'Core European dark-fiber ring linking Equinix PA4/FR5/AM5/LD8, Interxion MRS1/2, and DATA4 Marcoussis with sub-10ms PQC encryption',
      'Requires physical duct diversity across Rhine-Main and Rhône Valley corridors against coordinated fiber sabotage'
    ]
  }
];

// ----------------------------------------------------------------------------
// 2. Authoritative Satellite Cyber Vulnerability Research Catalog
// ----------------------------------------------------------------------------
export const SATELLITE_CYBER_VULNERABILITIES: SatelliteVulnerability[] = [
  {
    id: 'SAT-VULN-01',
    title: 'Wiper Malware & Corrupt Firmware Injection on Satellite Terminals',
    cveOrReference: 'CVE-2022-26330 / AcidRain Wiper',
    mitreSpaceTactic: 'Impact / System Disruption',
    mitreTechniqueId: 'SP-0014 (Firmware Modification)',
    severity: 'CRITICAL',
    attackVector: 'User Terminal (VSAT)',
    description: 'Adversaries compromise ground-segment VPN concentrators and flash modems with destructive overwriting wiper routines, wiping MTD partition tables and bricking satellite communication endpoints.',
    realWorldPrecedent: 'AcidRain cyber-attack against Viasat KA-SAT network in Feb 2022, bricking tens of thousands of residential and industrial wind-turbine satellite modems across Europe within 45 minutes.',
    socMitigation: 'Hardware root of trust (RoT) enforcement with post-quantum signed firmware updates, dual-bank boot validation, and air-gapped terminal management.'
  },
  {
    id: 'SAT-VULN-02',
    title: 'GPS / GNSS Ephemeris Spoofing & Microsecond Meaconing',
    cveOrReference: 'NIST SP 800-193 / CISA Alert AA22-054A',
    mitreSpaceTactic: 'Defense Evasion / Signal Manipulation',
    mitreTechniqueId: 'SP-0008 (Signal Deception)',
    severity: 'CRITICAL',
    attackVector: 'RF Link / Downlink',
    description: 'High-power terrestrial transmitters broadcast spoofed L1/L2 pseudorandom code sequences slightly ahead in time. This shifts clock synchronization in electrical power substation Phasor Measurement Units (PMUs) and cell towers, causing blackout trips.',
    realWorldPrecedent: 'Black Sea & Baltic GPS spoofing incidents altering ship navigation headings and industrial SCADA time-tagging synchronization across coastal ports.',
    socMitigation: 'Multi-constellation cross-correlation (GPS + Galileo PRS + Starlink PNT signals), atomic rubidium holdover clocks, and cryptographic Chimera authentication.'
  },
  {
    id: 'SAT-VULN-03',
    title: 'Cleartext TT&C Command Injection & Unauthorized Maneuvering',
    cveOrReference: 'SP800-161 / CCSDS 350.0-G-2',
    mitreSpaceTactic: 'Execution / Spacecraft Hijacking',
    mitreTechniqueId: 'SP-0002 (Unauthorized Commanding)',
    severity: 'CRITICAL',
    attackVector: 'Space Segment',
    description: 'Legacy and commercial satellites frequently utilize unencrypted or weakly authenticated Telemetry, Tracking, and Command (TT&C) link protocols. Attackers with parabolic ground transmitters can inject attitude control thruster burns or safe-mode transitions.',
    realWorldPrecedent: 'Unauthorized commanding vulnerabilities discovered during DefCon Aerospace Village tests against commercial CubeSats and retired NOAA weather satellites.',
    socMitigation: 'Enforce AES-GCM-256 authenticated frame commanding with hardware-isolated onboard crypto chips and short-lived one-time challenge-response authorization.'
  },
  {
    id: 'SAT-VULN-04',
    title: 'High-Power Ground Uplink Jamming & Transponder Saturation',
    cveOrReference: 'ITU Radio Regulations Art. 15 / CISA Alert AA23-102A',
    mitreSpaceTactic: 'Denial of Service',
    mitreTechniqueId: 'SP-0006 (Uplink/Downlink Jamming)',
    severity: 'HIGH',
    attackVector: 'RF Link / Downlink',
    description: 'Ground-based electronic warfare (EW) phased-array emitters direct high-wattage continuous RF carriers across satellite uplink channels (e.g. Tobol system), forcing onboard AGC (Automatic Gain Control) to compress and deafen legitimate subscriber signals.',
    realWorldPrecedent: 'Widespread electronic jamming of Starlink and commercial communication satellites over Eastern European conflict zones.',
    socMitigation: 'Adaptive phased-array spatial nulling antennas, frequency-hopping spread spectrum (FHSS), and high-bandwidth optical inter-satellite laser links (ISL).'
  },
  {
    id: 'SAT-VULN-05',
    title: 'Ground Teleport BGP Hijacking & Satellite Traffic Interception',
    cveOrReference: 'RFC 7908 / BGP Route Leak',
    mitreSpaceTactic: 'Credential Access / Exfiltration',
    mitreTechniqueId: 'SP-0019 (Ground Station Compromise)',
    severity: 'HIGH',
    attackVector: 'Ground Control Teleport',
    description: 'Satellite downlink teleports connect space downlinks directly into terrestrial Tier-1 Internet backbones. Rouge autonomous systems (ASNs) execute BGP path poisoning to redirect unencrypted satellite downstream broadcast data through adversary monitoring enclaves.',
    realWorldPrecedent: 'Academic researchers demonstrated interception of commercial aircraft, maritime tanker, and military satellite communications using a $300 TV dish receiver.',
    socMitigation: 'Enforce RPKI route origin validation, mandatory IPsec/WireGuard tunnels over satellite links, and Zero Trust end-to-end packet encryption.'
  },
  {
    id: 'SAT-VULN-06',
    title: 'Radiation-Hardened Space Microcontroller Supply Chain Trojans',
    cveOrReference: 'DoD Instruction 5200.44 / MITRE Space ATT&CK',
    mitreSpaceTactic: 'Initial Access',
    mitreTechniqueId: 'SP-0001 (Supply Chain Compromise)',
    severity: 'HIGH',
    attackVector: 'Space Segment',
    description: 'Hardware bitstream trojans embedded into radiation-tolerant Field Programmable Gate Arrays (FPGAs) or System-on-Chips (SoCs) during manufacturing, designed to activate upon receiving a secret astronomical beacon sequence.',
    realWorldPrecedent: 'Aerospace defense audits detecting undocumented test-logic pins and backdoors in third-party space payload transceiver boards.',
    socMitigation: 'Hardware bitstream reverse engineering, formal cryptographic verification of FPGA synthesis, and post-quantum zero-knowledge attestation.'
  }
];

// ----------------------------------------------------------------------------
// 3. Active Orbital Satellite Constellations
// ----------------------------------------------------------------------------
export const GLOBAL_SATELLITE_FLEET: SatelliteAsset[] = [
  {
    id: 'SAT-STARLINK-V2-8821',
    name: 'Starlink-v2M #8821 (SpaceX)',
    constellation: 'Starlink',
    orbitType: 'LEO',
    altitudeKm: 550,
    inclinationDeg: 53.2,
    speedKmh: 27360,
    frequencyBands: ['Ku-Band (12-18 GHz)', 'Ka-Band (26-40 GHz)', 'Optical Laser ISL (1550nm)'],
    primaryMission: 'Low-Latency Global Broadband & Autonomous Defense Relay',
    threatLevel: 'CRITICAL',
    activeVulnerabilities: [SATELLITE_CYBER_VULNERABILITIES[0], SATELLITE_CYBER_VULNERABILITIES[3]],
    initialTheta: 0.45,
    orbitRadiusRatio: 1.15,
    colorHex: '#38bdf8', // Cyan
    downlinkTarget: { city: 'Ashburn', lat: 39.0438, lng: -77.4874 }
  },
  {
    id: 'SAT-IRIDIUM-NEXT-142',
    name: 'Iridium NEXT SV-142',
    constellation: 'Iridium NEXT',
    orbitType: 'LEO',
    altitudeKm: 780,
    inclinationDeg: 86.4,
    speedKmh: 26850,
    frequencyBands: ['L-Band (1.6 GHz)', 'Ka-Band Inter-Satellite Crosslinks'],
    primaryMission: 'Global Maritime & Aviation Emergency Voice/Data Mesh',
    threatLevel: 'HIGH',
    activeVulnerabilities: [SATELLITE_CYBER_VULNERABILITIES[2], SATELLITE_CYBER_VULNERABILITIES[4]],
    initialTheta: 1.85,
    orbitRadiusRatio: 1.22,
    colorHex: '#a855f7', // Purple
    downlinkTarget: { city: 'London', lat: 51.5074, lng: -0.1278 }
  },
  {
    id: 'SAT-VIASAT-3-AMER',
    name: 'Viasat-3 Americas (GEO)',
    constellation: 'Viasat-3',
    orbitType: 'GEO',
    altitudeKm: 35786,
    inclinationDeg: 0.1,
    speedKmh: 11050,
    frequencyBands: ['Ka-Band (1 Tbps Aggregate Throughput)'],
    primaryMission: 'High-Density Terrestrial & In-Flight Passenger Connectivity',
    threatLevel: 'CRITICAL',
    activeVulnerabilities: [SATELLITE_CYBER_VULNERABILITIES[0], SATELLITE_CYBER_VULNERABILITIES[3]],
    initialTheta: 3.14,
    orbitRadiusRatio: 1.62,
    colorHex: '#ef4444', // Red
    downlinkTarget: { city: 'Denver', lat: 39.7392, lng: -104.9903 }
  },
  {
    id: 'SAT-GPS-III-SV06',
    name: 'GPS Block III-06 (Amelia Earhart)',
    constellation: 'GPS Block III',
    orbitType: 'MEO',
    altitudeKm: 20200,
    inclinationDeg: 55.0,
    speedKmh: 13900,
    frequencyBands: ['L1C (1575.42 MHz)', 'L2C (1227.60 MHz)', 'L5 (1176.45 MHz)', 'M-Code'],
    primaryMission: 'Global Position, Navigation & Precision Timing (PNT)',
    threatLevel: 'CRITICAL',
    activeVulnerabilities: [SATELLITE_CYBER_VULNERABILITIES[1], SATELLITE_CYBER_VULNERABILITIES[5]],
    initialTheta: 4.5,
    orbitRadiusRatio: 1.38,
    colorHex: '#f59e0b', // Amber
    downlinkTarget: { city: 'Frankfurt', lat: 50.1109, lng: 8.6821 }
  },
  {
    id: 'SAT-GALILEO-FOC-24',
    name: 'Galileo FOC GSAT0224 (Elena)',
    constellation: 'Galileo',
    orbitType: 'MEO',
    altitudeKm: 23222,
    inclinationDeg: 56.0,
    speedKmh: 13000,
    frequencyBands: ['E1', 'E5a', 'E5b', 'E6 Public Regulated Service (PRS)'],
    primaryMission: 'European Autonomous Civil & Classified Defense Geolocation',
    threatLevel: 'HIGH',
    activeVulnerabilities: [SATELLITE_CYBER_VULNERABILITIES[1], SATELLITE_CYBER_VULNERABILITIES[2]],
    initialTheta: 5.4,
    orbitRadiusRatio: 1.42,
    colorHex: '#10b981', // Emerald
    downlinkTarget: { city: 'Marseille', lat: 43.2965, lng: 5.3698 }
  },
  {
    id: 'SAT-O3B-MPOWER-04',
    name: 'O3b mPOWER 4 (SES)',
    constellation: 'O3b mPOWER',
    orbitType: 'MEO',
    altitudeKm: 8000,
    inclinationDeg: 0.0,
    speedKmh: 18900,
    frequencyBands: ['Ka-Band Dynamically Steered Spot Beams (up to 10 Gbps/beam)'],
    primaryMission: 'High-Throughput Maritime, Government & Cloud Edge Trunking',
    threatLevel: 'HIGH',
    activeVulnerabilities: [SATELLITE_CYBER_VULNERABILITIES[3], SATELLITE_CYBER_VULNERABILITIES[4]],
    initialTheta: 2.3,
    orbitRadiusRatio: 1.28,
    colorHex: '#06b6d4', // Cyan/Teal
    downlinkTarget: { city: 'Singapore', lat: 1.3521, lng: 103.8198 }
  }
];

// ----------------------------------------------------------------------------
// 4. Critical Infrastructure Edge Nodes & Threat Cluster Nexus
// ----------------------------------------------------------------------------
export const CRITICAL_EDGE_NODES: CriticalInfrastructureNode[] = [
  {
    id: 'NODE-US-ASHBURN',
    name: 'Ashburn Data Center Alley / Equinix DC2',
    facility: 'Equinix DC2 & MAE-East Peering Nexus',
    facilityType: 'Tier 4 Hyperscale IXP',
    city: 'Ashburn, VA',
    country: 'United States',
    countryCode: 'US',
    lat: 39.0438,
    lng: -77.4874,
    bgpAsn: 'AS13335 (Cloudflare) / AS16509 (Amazon AWS)',
    peakThroughputTbps: 185.4,
    connectedCables: ['MAREA Transatlantic', 'Grace Hopper Backhaul', 'Dunant'],
    anomalyDelta: +18.4,
    threatLevel: 'CRITICAL',
    activeAttacks: ['Credential Stuffing at Ingress BGP Router', 'SYN Flood Targeting DNS Root Mirror'],
    ztnaEnforced: true,
    telemetrySource: 'Edge firewall cluster fw-va-01 (OpenBSD PF)'
  },
  {
    id: 'NODE-DE-FRANKFURT',
    name: 'DE-CIX Frankfurt Metro Hub',
    facility: 'DE-CIX Interxion FRA1-FRA16 Core',
    facilityType: 'Tier 4 Hyperscale IXP',
    city: 'Frankfurt am Main',
    country: 'Germany',
    countryCode: 'DE',
    lat: 50.1109,
    lng: 8.6821,
    bgpAsn: 'AS6695 (DE-CIX Management) / AS3320 (Deutsche Telekom)',
    peakThroughputTbps: 17.2,
    connectedCables: ['SEA-ME-WE 6 Backhaul', 'Marseille-Frankfurt Terrestrial Link'],
    anomalyDelta: +14.2,
    threatLevel: 'CRITICAL',
    activeAttacks: ['BGP Prefix Hijack Probe', 'API Exploitation against SCADA Power Relay'],
    ztnaEnforced: true,
    telemetrySource: 'Core border router br-fra-02 (Linux nftables + eBPF)'
  },
  {
    id: 'NODE-JP-TOKYO',
    name: 'Tokyo Otemachi JPIX Interchange',
    facility: 'NTT Communications Otemachi Telehouse',
    facilityType: 'Financial BGP Core',
    city: 'Tokyo',
    country: 'Japan',
    countryCode: 'JP',
    lat: 35.6895,
    lng: 139.6917,
    bgpAsn: 'AS2516 (KDDI) / AS2914 (NTT America)',
    peakThroughputTbps: 28.5,
    connectedCables: ['PC-1 (Pacific Crossing)', 'Unity', 'FASTER', 'SJC2'],
    anomalyDelta: +12.9,
    threatLevel: 'HIGH',
    activeAttacks: ['State-Sponsored ICS Reconnaissance', 'DNS Amplification Ingress Probe'],
    ztnaEnforced: true,
    telemetrySource: 'Palo Alto PA-7080 Cluster (OT-Purdue-Enclave)'
  },
  {
    id: 'NODE-SG-TUAS',
    name: 'Tuas Cable Landing Station (Singapore)',
    facility: 'Singtel Tuas Submarine Teleport & Equinix SG1',
    facilityType: 'Submarine Cable Landing Station',
    city: 'Tuas',
    country: 'Singapore',
    countryCode: 'SG',
    lat: 1.3521,
    lng: 103.8198,
    bgpAsn: 'AS4657 (StarHub) / AS7473 (Singtel Global)',
    peakThroughputTbps: 64.0,
    connectedCables: ['SEA-ME-WE 5 & 6', 'Asia-Pacific Gateway (APG)', 'SJC2'],
    anomalyDelta: +16.7,
    threatLevel: 'CRITICAL',
    activeAttacks: ['DDoS Volumetric Burst 450 Gbps', 'Optical Multiplexing Framing Error'],
    ztnaEnforced: false,
    telemetrySource: 'Edge gateway fw-sg-tuas (FreeBSD IPFW Table Enforcement)'
  },
  {
    id: 'NODE-FR-MARSEILLE',
    name: 'Marseille Subsea Gateway (MRS Hub)',
    facility: 'Digital Realty Interxion MRS1-MRS4 Teleport',
    facilityType: 'Submarine Cable Landing Station',
    city: 'Marseille',
    country: 'France',
    countryCode: 'FR',
    lat: 43.2965,
    lng: 5.3698,
    bgpAsn: 'AS8218 (Zayo Europe) / AS5410 (Bouygues)',
    peakThroughputTbps: 48.0,
    connectedCables: ['SEA-ME-WE 6', 'Peace Cable', '2Africa', 'AAE-1'],
    anomalyDelta: +22.1,
    threatLevel: 'CRITICAL',
    activeAttacks: ['Industrial SCADA Infiltration Target', 'Dark-Web Access Key Leak Exploitation'],
    ztnaEnforced: true,
    telemetrySource: 'Border packet engine br-mrs-01 (Linux nftables + XDP)'
  },
  {
    id: 'NODE-GB-LONDON',
    name: 'London Docklands Telehouse North',
    facility: 'LINX Telehouse North & East Campus',
    facilityType: 'Tier 4 Hyperscale IXP',
    city: 'London',
    country: 'United Kingdom',
    countryCode: 'GB',
    lat: 51.5074,
    lng: -0.1278,
    bgpAsn: 'AS5459 (LINX) / AS2856 (BT Group)',
    peakThroughputTbps: 22.8,
    connectedCables: ['Grace Hopper UK Extension', 'Apollo Submarine', 'Yellow/AC-2'],
    anomalyDelta: +9.4,
    threatLevel: 'ELEVATED',
    activeAttacks: ['Slowloris HTTP Exhaustion Probe', 'SSL Re-negotiation Anomaly'],
    ztnaEnforced: true,
    telemetrySource: 'Security Gateway fw-lon-01 (OpenBSD PF)'
  },
  {
    id: 'NODE-BR-SAOPAULO',
    name: 'São Paulo IX.br Peering Hub',
    facility: 'Equinix SP4 & NIC.br Central Peering Point',
    facilityType: 'Tier 4 Hyperscale IXP',
    city: 'São Paulo',
    country: 'Brazil',
    countryCode: 'BR',
    lat: -23.5505,
    lng: -46.6333,
    bgpAsn: 'AS26162 (IX.br São Paulo) / AS18881 (TELEFÔNICA BRASIL)',
    peakThroughputTbps: 31.0,
    connectedCables: ['EllaLink Transatlantic', 'Seabras-1', 'Monet', 'SACS'],
    anomalyDelta: +11.3,
    threatLevel: 'HIGH',
    activeAttacks: ['Credential Stuffing against Core RADIUS', 'SNMP Traversal Scan'],
    ztnaEnforced: true,
    telemetrySource: 'Edge firewall fw-sp-01 (FreeBSD IPFW)'
  },
  {
    id: 'NODE-AU-SYDNEY',
    name: 'Sydney Alexandria Data Nexus (SY1-SY5)',
    facility: 'Equinix SY1-SY5 & NSW Grid Ingress',
    facilityType: 'Power Grid SCADA Nexus',
    city: 'Sydney',
    country: 'Australia',
    countryCode: 'AU',
    lat: -33.8688,
    lng: 151.2093,
    bgpAsn: 'AS133612 (Equinix AU) / AS1221 (Telstra)',
    peakThroughputTbps: 14.5,
    connectedCables: ['Southern Cross NEXT', 'Hawaiki Cable', 'Japan-Guam-Australia (JGA)'],
    anomalyDelta: +8.9,
    threatLevel: 'ELEVATED',
    activeAttacks: ['DNP3 Unauthenticated Command Probe', 'Subsea Repeater Monitoring Port Knock'],
    ztnaEnforced: true,
    telemetrySource: 'Edge inspection node fw-syd-01 (Palo Alto DAG)'
  },
  {
    id: 'NODE-MIAMI-NAP',
    name: 'Equinix MI1 — NAP of the Americas (Miami)',
    facility: 'Equinix MI1 Tier-4 Carrier Hotel & Hemispheric IXP (50 NE 9th St)',
    facilityType: 'Tier 4 Hyperscale IXP',
    city: 'Miami, FL',
    country: 'United States',
    countryCode: 'US',
    lat: 25.7824,
    lng: -80.1936,
    bgpAsn: 'AS23520 (Columbus/Liberty) / AS12956 (Telxius) / AS13335 (Cloudflare)',
    peakThroughputTbps: 92.6,
    connectedCables: [
      'Global Caribbean Fiber (GCF)',
      'Southern Caribbean Fiber (SCF via PR)',
      'ARCOS-1',
      'AMX-1',
      'SAm-1',
      'Monet',
      'PCCS',
      'MAYA-1',
      'BRUSA Backhaul'
    ],
    anomalyDelta: +19.3,
    threatLevel: 'CRITICAL',
    activeAttacks: [
      'BGP Route Leak Probe Targeting Caribbean-to-EU Transit Prefixes',
      'Volumetric UDP Reflection Burst Across ARCOS-1 & GCF Peering Fabric'
    ],
    ztnaEnforced: true,
    telemetrySource: 'Hemispheric border cluster fw-mia-nap01 (OpenBSD PF + Linux eBPF XDP)'
  },
  {
    id: 'NODE-GUADELOUPE-GCF',
    name: 'Pointe-à-Pitre / Jarry Subsea Nexus (GCF & SCF)',
    facility: 'Guadeloupe Global & Southern Caribbean Fiber CLS (EU Outermost Region)',
    facilityType: 'Submarine Cable Landing Station',
    city: 'Pointe-à-Pitre',
    country: 'Guadeloupe (France / EU)',
    countryCode: 'GP',
    lat: 16.2415,
    lng: -61.5331,
    bgpAsn: 'AS3215 (Orange S.A. EU) / AS36086 (Global Caribbean Network)',
    peakThroughputTbps: 34.8,
    connectedCables: [
      'Global Caribbean Fiber (GCF)',
      'Southern Caribbean Fiber (SCF)',
      'ECFS / Antilles Sovereign Ring'
    ],
    anomalyDelta: +13.6,
    threatLevel: 'HIGH',
    activeAttacks: [
      'ANSSI Sovereign Failover Probe on Transatlantic PQC Tunnel',
      'DWDM Optical Control-Plane Scan on Lesser Antilles Spur'
    ],
    ztnaEnforced: true,
    telemetrySource: 'EU Outermost Gateway fw-gp-gcf01 (Linux nftables + ML-KEM-768 ZTNA)'
  }
];

// ----------------------------------------------------------------------------
// 5. Active Global Satellite Vulnerability & Jamming Zones
// Correlated with Electronic Warfare (EW), Signal Jamming & Interference
// ----------------------------------------------------------------------------
export const GLOBAL_SATELLITE_JAMMING_ZONES: SatelliteVulnerabilityZone[] = [
  {
    id: 'JAM-ZONE-EASTMED',
    name: 'Eastern Mediterranean & Cyprus Corridor',
    region: 'Levantine Basin & Aegean Air Corridor',
    country: 'Cyprus / International Waters',
    countryCode: 'CY',
    lat: 34.8500,
    lng: 33.6500,
    radiusKm: 340,
    interferenceType: 'GPS/GNSS Meaconing Spoofing',
    affectedConstellations: ['GPS Block III', 'Galileo', 'Starlink'],
    severity: 'CRITICAL',
    intensityDbmPerHz: -72,
    targetedCriticalNodes: ['Marseille Subsea Hub', 'DE-CIX Frankfurt'],
    correlatedTelemetryImpact: 'Severe GPS time drifting detected in maritime AIS transponders & offshore SCADA perimeter nodes; 21.4% jitter anomaly.',
    activeEmittersCount: 7,
    reportedSince: '72 hours ago',
    mitigationRecommendation: 'Switch edge firewalls and synchrophasors to internal atomic holdover clock and Galileo PRS multi-band fallback.'
  },
  {
    id: 'JAM-ZONE-BALTIC',
    name: 'Baltic Maritime & Suwalki Gap Corridor',
    region: 'Baltic Sea, Gulf of Finland & Kaliningrad Border',
    country: 'Poland / Lithuania / Baltic Sea',
    countryCode: 'LT',
    lat: 54.7100,
    lng: 20.5100,
    radiusKm: 420,
    interferenceType: 'High-Power Ka/Ku Chirp Jamming',
    affectedConstellations: ['GPS Block III', 'Galileo', 'Iridium NEXT', 'Starlink'],
    severity: 'CRITICAL',
    intensityDbmPerHz: -68,
    targetedCriticalNodes: ['DE-CIX Frankfurt', 'Telehouse London MRS Hub'],
    correlatedTelemetryImpact: 'Complete L1/L2 band loss in civil/defense aviation; synchronization loss across regional electric transmission SCADA rings (+180ms delay).',
    activeEmittersCount: 12,
    reportedSince: '14 days ongoing',
    mitigationRecommendation: 'Engage Starlink beamforming spatial nulling; route critical telemetry through Grace Hopper & terrestrial dark fiber.'
  },
  {
    id: 'JAM-ZONE-HORMUZ',
    name: 'Strait of Hormuz & Persian Gulf Maritime Chokepoint',
    region: 'Persian Gulf Oil Transit Highway',
    country: 'Oman / UAE / Iran Waters',
    countryCode: 'OM',
    lat: 26.5600,
    lng: 56.2500,
    radiusKm: 280,
    interferenceType: 'Downlink Transponder Saturation',
    affectedConstellations: ['Viasat-3', 'Starlink', 'Iridium NEXT'],
    severity: 'CRITICAL',
    intensityDbmPerHz: -75,
    targetedCriticalNodes: ['Jubail Petrochemical Complex', 'Tuas Cable Landing Station'],
    correlatedTelemetryImpact: 'SATCOM Ka-band transponder deafening; tanker telemetry failover to high-latency HF emergency radio; 14.8% telemetry packet drops.',
    activeEmittersCount: 5,
    reportedSince: '18 hours ago',
    mitigationRecommendation: 'Deploy WireGuard encrypted dual-tunneling over O3b mPOWER MEO steerable spot beams; drop unauthenticated AIS frames.'
  },
  {
    id: 'JAM-ZONE-BLACKSEA',
    name: 'Black Sea Coastal & Danube Estuary Basin',
    region: 'Western Black Sea Grain & Naval Corridor',
    country: 'Romania / Ukraine Coast',
    countryCode: 'RO',
    lat: 44.1800,
    lng: 28.6500,
    radiusKm: 310,
    interferenceType: 'GPS/GNSS Meaconing Spoofing',
    affectedConstellations: ['GPS Block III', 'Galileo', 'Starlink'],
    severity: 'HIGH',
    intensityDbmPerHz: -78,
    targetedCriticalNodes: ['DE-CIX Frankfurt', 'Equinix DC2 Ashburn'],
    correlatedTelemetryImpact: 'False ephemeris broadcasting causing 12km position offsets and timestamp resets on edge firewalls and perimeter cameras.',
    activeEmittersCount: 6,
    reportedSince: '5 days ongoing',
    mitigationRecommendation: 'Activate eBPF XDP filter to drop out-of-order UDP time-sync packets; enforce IEEE 1588 PTP over fiber.'
  },
  {
    id: 'JAM-ZONE-TAIWAN',
    name: 'Taiwan Strait & Luzon Sea Approaches',
    region: 'East Asian Semiconductor Supply Sea Lane',
    country: 'Taiwan / International Strait',
    countryCode: 'TW',
    lat: 23.9500,
    lng: 119.8500,
    radiusKm: 290,
    interferenceType: 'Optical Laser Crosslink Blindness',
    affectedConstellations: ['Starlink', 'O3b mPOWER'],
    severity: 'HIGH',
    intensityDbmPerHz: -82,
    targetedCriticalNodes: ['Tokyo Otemachi Core IXP', 'Tuas Cable Landing Station'],
    correlatedTelemetryImpact: 'Directed ground laser dazzler pulses causing temporary photodiode saturation on LEO inter-satellite links; rerouting latency +45ms.',
    activeEmittersCount: 4,
    reportedSince: '2 days ago',
    mitigationRecommendation: 'Force optical satellite crosslinks into secondary orbital inclination; verify PC-1 submarine trans-Pacific redundancy.'
  },
  {
    id: 'JAM-ZONE-REDSEA',
    name: 'Red Sea & Bab-el-Mandeb Chokepoint',
    region: 'Suez Gateway & Gulf of Aden',
    country: 'Djibouti / Yemen Strait',
    countryCode: 'DJ',
    lat: 12.5800,
    lng: 43.3500,
    radiusKm: 260,
    interferenceType: 'Downlink Transponder Saturation',
    affectedConstellations: ['Starlink', 'Viasat-3', 'Iridium NEXT'],
    severity: 'CRITICAL',
    intensityDbmPerHz: -70,
    targetedCriticalNodes: ['Marseille Subsea Hub', 'Tuas Cable Landing Station'],
    correlatedTelemetryImpact: 'Simultaneous subsea fiber cut risk and SATCOM jamming forcing emergency satellite failover into severe packet loss (34.2%).',
    activeEmittersCount: 8,
    reportedSince: '24 hours ago',
    mitigationRecommendation: 'Prioritize telemetry through EllaLink and Trans-African terrestrial rings; engage post-quantum encryption on emergency satellite packets.'
  }
];

// ============================================================================
// 5. Global Subsea Seismic Fault Zones & Cable Degradation Risks
// ============================================================================
export interface SeismicFaultZone {
  id: string;
  name: string;
  tectonicPlateBoundary: string;
  lat: number;
  lng: number;
  depthKm: number;
  simulatedMagnitude: number; // Richter scale
  seismicStrainStatus: 'CRITICAL_FAULT_SLIP' | 'HIGH_SUBDUCTION_STRAIN' | 'MODERATE_TREMOR' | 'QUIESCENT';
  riskLevel: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'NOMINAL';
  projectedPacketLossPct: number;
  associatedSubseaCables: string[];
  geologicalDescription: string;
}

export const GLOBAL_SEISMIC_FAULT_ZONES: SeismicFaultZone[] = [
  {
    id: 'SEISMIC-MANILA-TRENCH',
    name: 'Manila Trench Submarine Subduction Zone',
    tectonicPlateBoundary: 'Eurasian Plate under Sunda Plate / Philippine Mobile Belt',
    lat: 18.2500,
    lng: 119.5000,
    depthKm: 28.5,
    simulatedMagnitude: 7.3,
    seismicStrainStatus: 'CRITICAL_FAULT_SLIP',
    riskLevel: 'CRITICAL',
    projectedPacketLossPct: 18.4,
    associatedSubseaCables: ['SJC2', 'Asia-Pacific Gateway (APG)', 'Trans-Pacific Express'],
    geologicalDescription: 'Active megathrust subsea earthquake epicenter triggering bathymetric turbidity currents and benthic fiber bend strain in Luzon Strait.'
  },
  {
    id: 'SEISMIC-HELLENIC-ARC',
    name: 'Hellenic Subduction Trench (Crete / East Med)',
    tectonicPlateBoundary: 'African Plate subducting beneath Aegean Sea Plate',
    lat: 34.8000,
    lng: 24.5000,
    depthKm: 34.0,
    simulatedMagnitude: 6.8,
    seismicStrainStatus: 'HIGH_SUBDUCTION_STRAIN',
    riskLevel: 'CRITICAL',
    projectedPacketLossPct: 14.1,
    associatedSubseaCables: ['SEA-ME-WE 6', 'AAE-1', 'Peace Cable'],
    geologicalDescription: 'Deep underwater tectonic trench with frequent submarine mudslides capable of severing unarmored optical repeaters at 4,000m depth.'
  },
  {
    id: 'SEISMIC-SUNDA-ARC',
    name: 'Sunda Trench & Java Deep Fault Arc',
    tectonicPlateBoundary: 'Indo-Australian Plate under Eurasian Plate',
    lat: -7.5000,
    lng: 104.2000,
    depthKm: 42.0,
    simulatedMagnitude: 7.0,
    seismicStrainStatus: 'CRITICAL_FAULT_SLIP',
    riskLevel: 'CRITICAL',
    projectedPacketLossPct: 16.2,
    associatedSubseaCables: ['SEA-ME-WE 5', 'Indigo-West', 'Australia-Singapore Cable'],
    geologicalDescription: 'Volcanic and tectonic trench with active seabed displacement along the southern Indonesian maritime passage.'
  },
  {
    id: 'SEISMIC-CASCADIA',
    name: 'Cascadia Megathrust Subduction Zone',
    tectonicPlateBoundary: 'Juan de Fuca Plate under North American Plate',
    lat: 45.5000,
    lng: -125.8000,
    depthKm: 18.2,
    simulatedMagnitude: 5.9,
    seismicStrainStatus: 'HIGH_SUBDUCTION_STRAIN',
    riskLevel: 'HIGH',
    projectedPacketLossPct: 6.8,
    associatedSubseaCables: ['Jupiter', 'FASTER', 'PC-1'],
    geologicalDescription: 'Accumulated viscoelastic stress along the Pacific Northwest continental slope threatening trans-Pacific landing approaches.'
  },
  {
    id: 'SEISMIC-MID-ATLANTIC',
    name: 'Mid-Atlantic Ridge Romanche Fracture Zone',
    tectonicPlateBoundary: 'Divergent boundary between Eurasian and North American Plates',
    lat: 38.5000,
    lng: -32.5000,
    depthKm: 12.0,
    simulatedMagnitude: 5.3,
    seismicStrainStatus: 'MODERATE_TREMOR',
    riskLevel: 'ELEVATED',
    projectedPacketLossPct: 3.4,
    associatedSubseaCables: ['MAREA Transatlantic', 'Dunant'],
    geologicalDescription: 'Hydrothermal vent spreading center with moderate volcanic seismicity along the central abyssal plain.'
  },
  {
    id: 'SEISMIC-RYUKYU-TRENCH',
    name: 'Ryukyu Trench & Okinawa Trough',
    tectonicPlateBoundary: 'Philippine Sea Plate subducting beneath Eurasian Plate',
    lat: 26.5000,
    lng: 128.2000,
    depthKm: 22.0,
    simulatedMagnitude: 6.4,
    seismicStrainStatus: 'HIGH_SUBDUCTION_STRAIN',
    riskLevel: 'HIGH',
    projectedPacketLossPct: 8.7,
    associatedSubseaCables: ['Unity', 'FASTER', 'SJC2'],
    geologicalDescription: 'Back-arc basin rifting creating localized seafloor micro-fractures on Japan-Taiwan-Singapore trunk links.'
  }
];

export interface SubseaCableSegment {
  id: string;
  cableId: string;
  cableName: string;
  fromCoord: [number, number]; // [lng, lat]
  toCoord: [number, number];   // [lng, lat]
  fromName: string;
  toName: string;
  seismicRisk: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'NOMINAL';
  simulatedMagnitude: number;
  packetLossPct: number;
  physicalIntegrityPct: number;
  colorHex: string;
  seabedGeology: string;
  associatedFault: string;
}

export const SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC: SubseaCableSegment[] = [
  // MAREA Segments
  {
    id: 'SEG-MAREA-1',
    cableId: 'CABLE-MAREA',
    cableName: 'MAREA Transatlantic',
    fromCoord: [-75.9780, 36.8529],
    toCoord: [-48.1000, 41.2000],
    fromName: 'Virginia Beach Shelf',
    toName: 'Western Atlantic Abyssal Plain',
    seismicRisk: 'NOMINAL',
    simulatedMagnitude: 2.1,
    packetLossPct: 0.05,
    physicalIntegrityPct: 99.8,
    colorHex: '#10b981',
    seabedGeology: 'Stable sediment basin, passive continental margin',
    associatedFault: 'None (Passive Margin)'
  },
  {
    id: 'SEG-MAREA-2',
    cableId: 'CABLE-MAREA',
    cableName: 'MAREA Transatlantic',
    fromCoord: [-48.1000, 41.2000],
    toCoord: [-18.4000, 43.9000],
    fromName: 'Mid-Atlantic Ridge Transit',
    toName: 'Azores Continental Plateau',
    seismicRisk: 'ELEVATED',
    simulatedMagnitude: 5.3,
    packetLossPct: 3.4,
    physicalIntegrityPct: 94.2,
    colorHex: '#eab308',
    seabedGeology: 'Basaltic oceanic crust with thermal rift fractures',
    associatedFault: 'Mid-Atlantic Ridge Romanche Zone'
  },
  {
    id: 'SEG-MAREA-3',
    cableId: 'CABLE-MAREA',
    cableName: 'MAREA Transatlantic',
    fromCoord: [-18.4000, 43.9000],
    toCoord: [-2.9817, 43.3820],
    fromName: 'Bay of Biscay Shelf Slope',
    toName: 'Bilbao (Sopelana) Landing',
    seismicRisk: 'NOMINAL',
    simulatedMagnitude: 2.8,
    packetLossPct: 0.12,
    physicalIntegrityPct: 99.4,
    colorHex: '#10b981',
    seabedGeology: 'Cantabrian submarine canyon sediment fan',
    associatedFault: 'North Pyrenean Fault Line (Quiescent)'
  },

  // SEA-ME-WE 6 Segments
  {
    id: 'SEG-SMW6-1',
    cableId: 'CABLE-SMW6',
    cableName: 'SEA-ME-WE 6',
    fromCoord: [5.3698, 43.2965],
    toCoord: [14.2000, 37.5000],
    fromName: 'Marseille Hub MRS',
    toName: 'Tyrrhenian Basin / Sicily Strait',
    seismicRisk: 'NOMINAL',
    simulatedMagnitude: 3.2,
    packetLossPct: 0.2,
    physicalIntegrityPct: 98.9,
    colorHex: '#10b981',
    seabedGeology: 'Western Mediterranean bathyal plain',
    associatedFault: 'Calabrian Arc Peripheral'
  },
  {
    id: 'SEG-SMW6-2',
    cableId: 'CABLE-SMW6',
    cableName: 'SEA-ME-WE 6',
    fromCoord: [14.2000, 37.5000],
    toCoord: [32.3019, 31.2653],
    fromName: 'Hellenic Subduction Arc',
    toName: 'Port Said / Nile Fan',
    seismicRisk: 'CRITICAL',
    simulatedMagnitude: 6.8,
    packetLossPct: 14.1,
    physicalIntegrityPct: 82.5,
    colorHex: '#ef4444',
    seabedGeology: 'Pliny Trench megathrust shear with active mud volcanoes',
    associatedFault: 'Hellenic Subduction Trench'
  },
  {
    id: 'SEG-SMW6-3',
    cableId: 'CABLE-SMW6',
    cableName: 'SEA-ME-WE 6',
    fromCoord: [32.3019, 31.2653],
    toCoord: [43.1456, 11.5721],
    fromName: 'Red Sea Northern Graben',
    toName: 'Bab-el-Mandeb Chokepoint',
    seismicRisk: 'HIGH',
    simulatedMagnitude: 5.7,
    packetLossPct: 7.8,
    physicalIntegrityPct: 88.0,
    colorHex: '#f97316',
    seabedGeology: 'Afar triple junction active volcanic spreading rift',
    associatedFault: 'Red Sea Rift Axial Valley'
  },
  {
    id: 'SEG-SMW6-4',
    cableId: 'CABLE-SMW6',
    cableName: 'SEA-ME-WE 6',
    fromCoord: [43.1456, 11.5721],
    toCoord: [72.8777, 19.0760],
    fromName: 'Arabian Sea Abyssal Plain',
    toName: 'Mumbai Continental Shelf',
    seismicRisk: 'NOMINAL',
    simulatedMagnitude: 2.4,
    packetLossPct: 0.08,
    physicalIntegrityPct: 99.5,
    colorHex: '#10b981',
    seabedGeology: 'Indus River submarine delta sediment wedge',
    associatedFault: 'Owen Fracture Zone (Quiescent)'
  },
  {
    id: 'SEG-SMW6-5',
    cableId: 'CABLE-SMW6',
    cableName: 'SEA-ME-WE 6',
    fromCoord: [72.8777, 19.0760],
    toCoord: [103.6500, 1.3200],
    fromName: 'Bay of Bengal / Andaman Basin',
    toName: 'Tuas (Singapore) Landing',
    seismicRisk: 'HIGH',
    simulatedMagnitude: 6.2,
    packetLossPct: 8.5,
    physicalIntegrityPct: 89.2,
    colorHex: '#f97316',
    seabedGeology: 'Andaman back-arc rifting and Malacca Strait shallow bank',
    associatedFault: 'Sumatra-Andaman Fault Axis'
  },

  // Trans-Pacific Express Segments
  {
    id: 'SEG-TPE-1',
    cableId: 'CABLE-TPE',
    cableName: 'Trans-Pacific Express (TPE)',
    fromCoord: [121.6000, 31.4000],
    toCoord: [121.5000, 25.1000],
    fromName: 'Chongming (China)',
    toName: 'Danshui (Taiwan) / Luzon Approach',
    seismicRisk: 'CRITICAL',
    simulatedMagnitude: 7.3,
    packetLossPct: 18.4,
    physicalIntegrityPct: 78.9,
    colorHex: '#ef4444',
    seabedGeology: 'Manila Trench active subsea fault rupture zone',
    associatedFault: 'Manila Trench Submarine Subduction Zone'
  },
  {
    id: 'SEG-TPE-2',
    cableId: 'CABLE-TPE',
    cableName: 'Trans-Pacific Express (TPE)',
    fromCoord: [121.5000, 25.1000],
    toCoord: [139.8000, 35.5000],
    fromName: 'Ryukyu Arc Corridor',
    toName: 'Chikura / Tokyo Bay Hub',
    seismicRisk: 'HIGH',
    simulatedMagnitude: 6.4,
    packetLossPct: 8.7,
    physicalIntegrityPct: 90.1,
    colorHex: '#f97316',
    seabedGeology: 'Okinawa Trough submarine volcanic belt',
    associatedFault: 'Ryukyu Trench & Okinawa Trough'
  },
  {
    id: 'SEG-TPE-3',
    cableId: 'CABLE-TPE',
    cableName: 'Trans-Pacific Express (TPE)',
    fromCoord: [139.8000, 35.5000],
    toCoord: [-123.9700, 45.2000],
    fromName: 'North Pacific Basin',
    toName: 'Nedonna Beach (Oregon, USA)',
    seismicRisk: 'HIGH',
    simulatedMagnitude: 5.9,
    packetLossPct: 6.8,
    physicalIntegrityPct: 91.5,
    colorHex: '#f97316',
    seabedGeology: 'Cascadia continental slope with active turbidity channels',
    associatedFault: 'Cascadia Megathrust Subduction Zone'
  },

  // 2Africa Segments
  {
    id: 'SEG-2AFRICA-1',
    cableId: 'CABLE-2AFRICA',
    cableName: '2Africa East-West Ring',
    fromCoord: [-0.7500, 50.8000],
    toCoord: [-17.4500, 14.7000],
    fromName: 'Bude (UK) Shelf',
    toName: 'Dakar (Senegal)',
    seismicRisk: 'NOMINAL',
    simulatedMagnitude: 2.1,
    packetLossPct: 0.04,
    physicalIntegrityPct: 99.8,
    colorHex: '#10b981',
    seabedGeology: 'West African passive continental shelf',
    associatedFault: 'None (Passive Margin)'
  },
  {
    id: 'SEG-2AFRICA-2',
    cableId: 'CABLE-2AFRICA',
    cableName: '2Africa East-West Ring',
    fromCoord: [-17.4500, 14.7000],
    toCoord: [18.4200, -33.9200],
    fromName: 'Gulf of Guinea',
    toName: 'Yzerfontein (Cape Town, SA)',
    seismicRisk: 'NOMINAL',
    simulatedMagnitude: 2.3,
    packetLossPct: 0.06,
    physicalIntegrityPct: 99.7,
    colorHex: '#10b981',
    seabedGeology: 'South Atlantic abyssal plain sediment',
    associatedFault: 'Walvis Ridge (Aseismic)'
  },
  {
    id: 'SEG-2AFRICA-3',
    cableId: 'CABLE-2AFRICA',
    cableName: '2Africa East-West Ring',
    fromCoord: [18.4200, -33.9200],
    toCoord: [43.1456, 11.5721],
    fromName: 'Mozambique Channel',
    toName: 'Djibouti Landing Hub',
    seismicRisk: 'HIGH',
    simulatedMagnitude: 5.8,
    packetLossPct: 7.2,
    physicalIntegrityPct: 89.5,
    colorHex: '#f97316',
    seabedGeology: 'East African Rift maritime extension & Gulf of Aden',
    associatedFault: 'Gulf of Aden Sheared Margin'
  }
];

// ============================================================================
// 6. Inter-Satellite Optical Laser Crosslink (OISL) Telemetry
// ============================================================================
export interface InterSatelliteLinkTelemetry {
  id: string;
  constellation: string;
  orbitType: 'LEO' | 'MEO';
  primarySat: string;
  targetSat: string;
  linkType: 'Optical Laser (OISL 1550nm)' | 'Ka-Band Inter-Satellite RF (32 GHz)' | 'V-Band Crosslink (60 GHz)';
  islLatencyMs: number;
  nominalLatencyMs: number;
  snrDb: number;
  nominalSnrDb: number;
  laserPointingJitterUrad: number;
  opticalPowerMarginDb: number;
  dopplerShiftKhz: number;
  throughputGbps: number;
  linkState: 'OPTIMAL' | 'JITTER_FLUX' | 'DEGRADED';
  orbitalPlane: string;
}

export const SIMULATED_INTER_SATELLITE_LINKS: InterSatelliteLinkTelemetry[] = [
  {
    id: 'ISL-STARLINK-LEO-01-02',
    constellation: 'Starlink V2 Gen2 Mesh',
    orbitType: 'LEO',
    primarySat: 'Starlink V2-LEO-01',
    targetSat: 'Starlink V2-LEO-02',
    linkType: 'Optical Laser (OISL 1550nm)',
    islLatencyMs: 4.2,
    nominalLatencyMs: 4.0,
    snrDb: 28.6,
    nominalSnrDb: 29.0,
    laserPointingJitterUrad: 0.42,
    opticalPowerMarginDb: 8.4,
    dopplerShiftKhz: 14.2,
    throughputGbps: 100,
    linkState: 'OPTIMAL',
    orbitalPlane: 'Plane 1A (53.2° Inclination, 550 km)'
  },
  {
    id: 'ISL-STARLINK-POLAR-09-10',
    constellation: 'Starlink Polar Shell',
    orbitType: 'LEO',
    primarySat: 'Starlink Polar-LEO-09',
    targetSat: 'Starlink Polar-LEO-10',
    linkType: 'Optical Laser (OISL 1550nm)',
    islLatencyMs: 6.8,
    nominalLatencyMs: 6.5,
    snrDb: 24.2,
    nominalSnrDb: 27.5,
    laserPointingJitterUrad: 1.15,
    opticalPowerMarginDb: 5.8,
    dopplerShiftKhz: 48.6,
    throughputGbps: 100,
    linkState: 'OPTIMAL',
    orbitalPlane: 'Polar Shell 4 (97.6° Sun-Synchronous, 560 km)'
  },
  {
    id: 'ISL-O3B-MPOWER-MEO-04-05',
    constellation: 'O3b mPOWER MEO Relay',
    orbitType: 'MEO',
    primarySat: 'O3b mPOWER-04',
    targetSat: 'O3b mPOWER-05',
    linkType: 'Ka-Band Inter-Satellite RF (32 GHz)',
    islLatencyMs: 28.4,
    nominalLatencyMs: 27.8,
    snrDb: 31.5,
    nominalSnrDb: 32.0,
    laserPointingJitterUrad: 0.18,
    opticalPowerMarginDb: 12.0,
    dopplerShiftKhz: 5.4,
    throughputGbps: 30,
    linkState: 'OPTIMAL',
    orbitalPlane: 'Equatorial MEO Plane (0.0° Inclination, 8,000 km)'
  },
  {
    id: 'ISL-IRIDIUM-NEXT-14-15',
    constellation: 'Iridium NEXT Global Crosslink',
    orbitType: 'LEO',
    primarySat: 'Iridium-NEXT-LEO-14',
    targetSat: 'Iridium-NEXT-LEO-15',
    linkType: 'Ka-Band Inter-Satellite RF (32 GHz)',
    islLatencyMs: 11.2,
    nominalLatencyMs: 8.5,
    snrDb: 18.2,
    nominalSnrDb: 24.0,
    laserPointingJitterUrad: 2.45,
    opticalPowerMarginDb: 3.1,
    dopplerShiftKhz: 68.2,
    throughputGbps: 10,
    linkState: 'DEGRADED',
    orbitalPlane: 'Plane 6 (86.4° Polar, 780 km)'
  },
  {
    id: 'ISL-STARLINK-MED-05-06',
    constellation: 'Starlink V2 (Med Transit)',
    orbitType: 'LEO',
    primarySat: 'Starlink V2-LEO-05',
    targetSat: 'Starlink V2-LEO-06',
    linkType: 'Optical Laser (OISL 1550nm)',
    islLatencyMs: 14.6,
    nominalLatencyMs: 5.2,
    snrDb: 13.9,
    nominalSnrDb: 28.0,
    laserPointingJitterUrad: 3.82,
    opticalPowerMarginDb: 1.8,
    dopplerShiftKhz: 88.5,
    throughputGbps: 60,
    linkState: 'JITTER_FLUX',
    orbitalPlane: 'Plane 3B (Eastern Mediterranean EW corridor)'
  },
  {
    id: 'ISL-GALILEO-TIME-20-21',
    constellation: 'Galileo FOC Timing Relay',
    orbitType: 'MEO',
    primarySat: 'Galileo GSAT-0220',
    targetSat: 'Galileo GSAT-0221',
    linkType: 'V-Band Crosslink (60 GHz)',
    islLatencyMs: 64.2,
    nominalLatencyMs: 63.8,
    snrDb: 34.2,
    nominalSnrDb: 34.5,
    laserPointingJitterUrad: 0.12,
    opticalPowerMarginDb: 15.2,
    dopplerShiftKhz: 3.1,
    throughputGbps: 5,
    linkState: 'OPTIMAL',
    orbitalPlane: 'Walker 24/3/1 (56.0° Inclination, 23,222 km)'
  }
];

// ============================================================================
// 7. Major Cable Landing Stations & LEO/MEO Satellite Ground Teleports
// ============================================================================
export interface MajorInfrastructureStation {
  id: string;
  name: string;
  type: 'SUBSEA_LANDING_STATION' | 'LEO_MEO_GROUND_TELEPORT';
  facilityName: string;
  city: string;
  country: string;
  countryCode: string;
  lat: number;
  lng: number;
  rttLatencyMs: number;
  connectionStatus: 'ONLINE_REDUNDANT' | 'DEGRADED_JITTER' | 'SEISMIC_ALERT' | 'STANDBY_FAILOVER';
  connectedSystems: string[];
  operator: string;
  powerGridStatus: string;
  physicalSecurityLevel: string;
}

export const MAJOR_INFRASTRUCTURE_STATIONS: MajorInfrastructureStation[] = [
  // Subsea Cable Landing Stations
  {
    id: 'STATION-ES-SOPELANA',
    name: 'Sopelana Cable Landing Station (Bilbao)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Telxius Bilbao International Subsea Landing Hub',
    city: 'Bilbao (Sopelana)',
    country: 'Spain',
    countryCode: 'ES',
    lat: 43.3820,
    lng: -2.9817,
    rttLatencyMs: 18.2,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['MAREA Transatlantic', 'Grace Hopper Backhaul'],
    operator: 'Telxius / Meta / Microsoft',
    powerGridStatus: 'Grid Nominal (Dual Substation + N+2 UPS)',
    physicalSecurityLevel: 'NATO Hardened / Biometric Mantraps'
  },
  {
    id: 'STATION-US-VIRGINIA-BEACH',
    name: 'Virginia Beach Landing Hub & Teleport',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Telxius / GlobalMarine Virginia Beach CLS',
    city: 'Virginia Beach, VA',
    country: 'United States',
    countryCode: 'US',
    lat: 36.8529,
    lng: -75.9780,
    rttLatencyMs: 14.5,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['MAREA', 'Dunant', 'BRUSA', 'SAEx1'],
    operator: 'Telxius / Google Cloud / Amazon',
    powerGridStatus: 'Grid Nominal (PJM Interconnection N+2)',
    physicalSecurityLevel: 'DoD Tier 4 Compliant Perimeter'
  },
  {
    id: 'STATION-FR-MARSEILLE',
    name: 'Marseille Subsea Gateway (MRS Hub)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Interxion / Digital Realty Marseille MRS1-MRS4',
    city: 'Marseille',
    country: 'France',
    countryCode: 'FR',
    lat: 43.2965,
    lng: 5.3698,
    rttLatencyMs: 21.4,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['SEA-ME-WE 6', '2Africa', 'Peace Cable', 'AAE-1'],
    operator: 'Digital Realty / Orange Wholesale',
    powerGridStatus: 'Grid Nominal (RTE France 225kV Grid)',
    physicalSecurityLevel: 'Strict ISO 27001 / Armed Sentry'
  },
  {
    id: 'STATION-EG-PORTSAID',
    name: 'Port Said & Abu Talat Landing Nexus',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Telecom Egypt Mediterranean Subsea Demarcation',
    city: 'Port Said / Abu Talat',
    country: 'Egypt',
    countryCode: 'EG',
    lat: 31.2653,
    lng: 32.3019,
    rttLatencyMs: 38.9,
    connectionStatus: 'SEISMIC_ALERT',
    connectedSystems: ['SEA-ME-WE 5 & 6', 'AAE-1', 'FLAG Europe-Asia'],
    operator: 'Telecom Egypt',
    powerGridStatus: 'Generator Active (Redundant Dual-Fuel Turbines)',
    physicalSecurityLevel: 'Suez Canal Authority Military Enclave'
  },
  {
    id: 'STATION-SG-TUAS',
    name: 'Tuas Submarine Cable Gateway',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Singtel Tuas Cable Landing Teleport',
    city: 'Tuas',
    country: 'Singapore',
    countryCode: 'SG',
    lat: 1.3200,
    lng: 103.6500,
    rttLatencyMs: 12.1,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['SEA-ME-WE 6', 'APG', 'SJC2', 'B2JS'],
    operator: 'Singtel Global / StarHub',
    powerGridStatus: 'Grid Nominal (Singapore Power Ultra-Reliable)',
    physicalSecurityLevel: 'Maritime Security Command Protected Zone'
  },
  {
    id: 'STATION-GB-BUDE',
    name: 'Bude Submarine Cable Station',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'GCHQ / Vodafone Enterprise Bude Cable Hub',
    city: 'Bude, Cornwall',
    country: 'United Kingdom',
    countryCode: 'GB',
    lat: 50.8300,
    lng: -4.5400,
    rttLatencyMs: 16.4,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Apollo', 'Grace Hopper', 'Yellow / AC-2', '2Africa'],
    operator: 'Vodafone / GCHQ Composite',
    powerGridStatus: 'Grid Nominal (National Grid Nuclear + Wind)',
    physicalSecurityLevel: 'UK Crown MoD Protected Airspace'
  },
  {
    id: 'STATION-BR-FORTALEZA',
    name: 'Fortaleza International Landing Station',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Telxius / Angola Cables Fortaleza Telehouse',
    city: 'Fortaleza',
    country: 'Brazil',
    countryCode: 'BR',
    lat: -3.7319,
    lng: -38.5267,
    rttLatencyMs: 32.8,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['EllaLink', 'Monet', 'SACS South Atlantic', 'Seabras-1'],
    operator: 'Angola Cables / Telxius Brasil',
    powerGridStatus: 'Grid Nominal (Solar/Wind Hydro Mixed)',
    physicalSecurityLevel: 'Biometric Access / Armed Security'
  },
  {
    id: 'STATION-JP-CHIKURA',
    name: 'Chikura Cable Landing Hub (Tokyo Metro)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'KDDI Chikura Ocean Teleport',
    city: 'Chikura, Chiba',
    country: 'Japan',
    countryCode: 'JP',
    lat: 34.9600,
    lng: 139.9500,
    rttLatencyMs: 19.8,
    connectionStatus: 'SEISMIC_ALERT',
    connectedSystems: ['Unity', 'FASTER', 'PC-1', 'JUPITER'],
    operator: 'KDDI / NTT Communications',
    powerGridStatus: 'Grid Nominal (TEPCO + Tsunami-Resistant UPS)',
    physicalSecurityLevel: 'Seismic Shock Absorbing Building (Magnitude 9.0)'
  },

  // LEO/MEO Satellite Ground Stations & Earth Teleports
  {
    id: 'TELEPORT-NO-SVALBARD',
    name: 'Svalbard Satellite Station (SvalSat 78°N)',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'KSAT Svalbard Arctic Teleport (150+ Radomes)',
    city: 'Longyearbyen, Svalbard',
    country: 'Norway',
    countryCode: 'NO',
    lat: 78.2300,
    lng: 15.4000,
    rttLatencyMs: 42.1,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Starlink Polar', 'Galileo FOC', 'Iridium NEXT', 'Copernicus Sentinel'],
    operator: 'Kongsberg Satellite Services (KSAT)',
    powerGridStatus: 'Longyearbyen Power Station + Dual Fuel Backup',
    physicalSecurityLevel: 'Arctic NATO Critical Facility'
  },
  {
    id: 'TELEPORT-US-BREWSTER',
    name: 'Brewster Earth Station & LEO Gateway',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'US Electrodynamics / SpaceX Gateway Brewster',
    city: 'Brewster, WA',
    country: 'United States',
    countryCode: 'US',
    lat: 48.1500,
    lng: -119.7000,
    rttLatencyMs: 15.2,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Starlink Gen2 Gateway', 'O3b mPOWER Primary', 'SES Space Relay'],
    operator: 'SpaceX / SES Satellites',
    powerGridStatus: 'Columbia River Hydropower (N+2 Redundant)',
    physicalSecurityLevel: 'FCC / FAA Protected Radio Quiet Zone'
  },
  {
    id: 'TELEPORT-GB-HAWLEY',
    name: 'Hawley Satellite Earth Station',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'SES / Starlink Hawley UK Teleport',
    city: 'Hawley, Hampshire',
    country: 'United Kingdom',
    countryCode: 'GB',
    lat: 51.3200,
    lng: -0.7800,
    rttLatencyMs: 19.4,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['O3b mPOWER European Gateway', 'Starlink European Downlink'],
    operator: 'SES Government Solutions',
    powerGridStatus: 'Grid Nominal (UK Power Networks Dual Feed)',
    physicalSecurityLevel: 'UK MoD Security Cleared Enclave'
  },
  {
    id: 'TELEPORT-GF-KOUROU',
    name: 'Kourou Space Teleport (Guiana Space Centre)',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'ESA / CNES Kourou Ground Tracking Station',
    city: 'Kourou',
    country: 'French Guiana',
    countryCode: 'GF',
    lat: 5.2500,
    lng: -52.8000,
    rttLatencyMs: 29.7,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Galileo Tracking', 'Ariane Space Relay', 'Viasat-3 Americas'],
    operator: 'European Space Agency (ESA) / CNES',
    powerGridStatus: 'Dedicated Biomass & Solar Microgrid + Generators',
    physicalSecurityLevel: 'French Foreign Legion Perimeter Guard'
  },
  {
    id: 'TELEPORT-AU-DUBBO',
    name: 'Dubbo Space Tracking & LEO Teleport',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'Optus / Starlink Dubbo Earth Gateway',
    city: 'Dubbo, NSW',
    country: 'Australia',
    countryCode: 'AU',
    lat: -32.2500,
    lng: 148.6000,
    rttLatencyMs: 24.6,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Starlink Australasia Gateway', 'O3b mPOWER Oceania'],
    operator: 'Optus Satellite / Telstra',
    powerGridStatus: 'Essential Energy Grid + Solar Array Backup',
    physicalSecurityLevel: 'Australian Critical Infrastructure Act Grade'
  },
  {
    id: 'TELEPORT-BE-REDU',
    name: 'Redu Space Centre (ESA Security & Cyber Hub)',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'ESA Cyber-Resilience and Space Security Center',
    city: 'Redu',
    country: 'Belgium',
    countryCode: 'BE',
    lat: 50.0000,
    lng: 5.1500,
    rttLatencyMs: 17.5,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Galileo In-Orbit Testing', 'Space Cyber Operations', 'PROBA Mission'],
    operator: 'European Space Agency (ESA)',
    powerGridStatus: 'High Reliability European Interconnect N+3',
    physicalSecurityLevel: 'ESA Classified Space Security Facility'
  },
  {
    id: 'TELEPORT-NZ-AWARUA',
    name: 'Awarua Satellite Tracking Ground Station',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'Southland Space Ground Station (46°S Polar)',
    city: 'Invercargill',
    country: 'New Zealand',
    countryCode: 'NZ',
    lat: -46.5300,
    lng: 168.3800,
    rttLatencyMs: 48.3,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['Starlink Deep Polar Pass', 'Planet Labs LEO', 'Rocket Lab Relay'],
    operator: 'Space Operations New Zealand',
    powerGridStatus: 'Manapouri Hydro Electric Dedicated Feed',
    physicalSecurityLevel: 'Five-Eyes Aligned Secure Perimeter'
  },
  {
    id: 'TELEPORT-CY-MAKARIOS',
    name: 'Makarios Satellite Earth Teleport',
    type: 'LEO_MEO_GROUND_TELEPORT',
    facilityName: 'CYTA Makarios Earth Teleport & Subsea Backhaul',
    city: 'Nicosia',
    country: 'Cyprus',
    countryCode: 'CY',
    lat: 34.9800,
    lng: 33.3200,
    rttLatencyMs: 54.2,
    connectionStatus: 'DEGRADED_JITTER',
    connectedSystems: ['Eutelsat Quantum', 'O3b mPOWER Levant', 'Starlink Backup'],
    operator: 'CYTA Global Wholesale',
    powerGridStatus: 'EAC Grid Nominal (Dual Substation)',
    physicalSecurityLevel: 'High Risk EW Interference Defense Zone'
  },
  // European Tier-1 Colocation Data Centers & IXP Interconnection Hubs
  {
    id: 'DC-EU-EQUINIX-PA4',
    name: 'Equinix PA4 Pantin (Paris Core IBX & France-IX)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Equinix PA4 International Business Exchange — Pantin',
    city: 'Paris',
    country: 'France',
    countryCode: 'FR',
    lat: 48.8943,
    lng: 2.4021,
    rttLatencyMs: 2.1,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['France-IX Paris', 'Dunant Backhaul', 'Amitié Backhaul', 'FLAP-D Terrestrial Ring', 'Outscale DirectLink'],
    operator: 'Equinix France',
    powerGridStatus: 'EDF 100% Nuclear/Renewable Dual-Feed (N+1 UPS)',
    physicalSecurityLevel: 'ISO 27001 · PCI-DSS · Biometric Man-Trap & Sovereign Cage'
  },
  {
    id: 'DC-EU-EQUINIX-FR5',
    name: 'Equinix FR5 Frankfurt (DE-CIX & BSI C5 Campus)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Equinix FR5 Kleyerstrasse — Frankfurt Core Campus',
    city: 'Frankfurt',
    country: 'Germany',
    countryCode: 'DE',
    lat: 50.1049,
    lng: 8.6362,
    rttLatencyMs: 6.4,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['DE-CIX Frankfurt (16+ Tbps Peak)', 'FLAP-D Terrestrial Ring', 'DORA Financial Cloud Core'],
    operator: 'Equinix Germany',
    powerGridStatus: 'Mainova Dual HV Utility Feeds (100% Renewable)',
    physicalSecurityLevel: 'BSI C5 · ISO 27001 · Tier III+ 24/7 Armed Perimeter'
  },
  {
    id: 'DC-EU-EQUINIX-AM5',
    name: 'Equinix AM5 Amsterdam (AMS-IX Science Park)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Equinix AM5 IBX — Amsterdam Zuidoost',
    city: 'Amsterdam',
    country: 'Netherlands',
    countryCode: 'NL',
    lat: 52.3017,
    lng: 4.9416,
    rttLatencyMs: 7.8,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['AMS-IX Core Switch Fabric', 'NL-ix', 'North Sea Subsea Landing Backhaul', 'FLAP-D Ring'],
    operator: 'Equinix Netherlands',
    powerGridStatus: 'Liander Dual Grid + Aquifer Thermal Cooling (PUE 1.18)',
    physicalSecurityLevel: 'ISO 27001 · SOC 2 Type II · Biometric Access Control'
  },
  {
    id: 'DC-EU-EQUINIX-LD8',
    name: 'Equinix LD8 London Docklands (LINX & Transatlantic Hub)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Equinix LD8 Harbour Exchange — Canary Wharf',
    city: 'London',
    country: 'United Kingdom',
    countryCode: 'GB',
    lat: 51.5008,
    lng: -0.0176,
    rttLatencyMs: 8.2,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['LINX LON1/LON2', 'Amitié UK Branch', 'Grace Hopper UK Backhaul', 'FLAP-D Channel Fiber'],
    operator: 'Equinix UK',
    powerGridStatus: 'UK Power Networks Dual Feed (2N Redundancy)',
    physicalSecurityLevel: 'ISO 27001 · Cyber Essentials Plus · Financial Clearing Grade'
  },
  {
    id: 'DC-EU-INTERXION-MRS12',
    name: 'Digital Realty Interxion MRS1 / MRS2 (Marseille Subsea Hub)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'Interxion MRS1/MRS2 Campus — Port of Marseille',
    city: 'Marseille',
    country: 'France',
    countryCode: 'FR',
    lat: 43.3145,
    lng: 5.3698,
    rttLatencyMs: 9.6,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['SEA-ME-WE 6', '2Africa', 'PEACE Cable', 'France-IX Marseille', 'DE-CIX Marseille'],
    operator: 'Digital Realty (Interxion France)',
    powerGridStatus: 'EDF Dual Substation + River Cooling Loop (PUE 1.22)',
    physicalSecurityLevel: 'SecNumCloud Hosting Eligible · 15+ Subsea Cable Termination Vault'
  },
  {
    id: 'DC-EU-DATA4-PARIS',
    name: 'DATA4 Paris-Saclay Campus (Marcoussis Sovereign DC)',
    type: 'SUBSEA_LANDING_STATION',
    facilityName: 'DATA4 Campus — Marcoussis (Essonne)',
    city: 'Marcoussis (Paris)',
    country: 'France',
    countryCode: 'FR',
    lat: 48.6416,
    lng: 2.2297,
    rttLatencyMs: 2.9,
    connectionStatus: 'ONLINE_REDUNDANT',
    connectedSystems: ['France-IX Direct', 'Outscale SecNumCloud Backbone', 'Dunant / Amitié Optical Links', 'DORA Sovereign Cloud'],
    operator: 'DATA4 Group',
    powerGridStatus: 'Dedicated 225kV RTE Private Substation (100% Carbon-Free)',
    physicalSecurityLevel: 'ANSSI SecNumCloud Eligible · High-Security Sovereign Campus'
  }
];


