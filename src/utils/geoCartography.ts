// ============================================================================
// Factual Cartographic Geometry & Projection Analysis Engine
// Powered by Natural Earth 110m Dataset & TopoJSON Standard Cartography
// ============================================================================
import * as topojson from 'topojson-client';
import worldData from 'world-atlas/countries-110m.json';

// 1. Factual Natural Earth Landmasses (124 polygon rings covering all continents & islands)
export const factualWorldLand: any = topojson.feature(worldData as any, (worldData as any).objects.land);

// 2. Factual 177 Sovereign Country Boundaries
export const factualCountries: any = topojson.feature(worldData as any, (worldData as any).objects.countries);

// 3. Factual Country Border Meshes (internal shared borders without duplicated coastlines)
export const factualCountryBorders: any = topojson.mesh(
  worldData as any,
  (worldData as any).objects.countries,
  (a: any, b: any) => a !== b
);

export interface SovereignCountryMeta {
  name: string;
  code: string;
  iso3: string;
  region: string;
  defenseFleetStatus: 'Hardened' | 'Active EDR' | 'Monitoring' | 'High Risk';
}

export const COUNTRY_METADATA_BY_ID: Record<string, SovereignCountryMeta> = {
  '840': { name: 'United States', code: 'US', iso3: 'USA', region: 'North America', defenseFleetStatus: 'Hardened' },
  '124': { name: 'Canada', code: 'CA', iso3: 'CAN', region: 'North America', defenseFleetStatus: 'Hardened' },
  '484': { name: 'Mexico', code: 'MX', iso3: 'MEX', region: 'North America', defenseFleetStatus: 'Active EDR' },
  '276': { name: 'Germany', code: 'DE', iso3: 'DEU', region: 'Western Europe', defenseFleetStatus: 'Hardened' },
  '826': { name: 'United Kingdom', code: 'GB', iso3: 'GBR', region: 'Western Europe', defenseFleetStatus: 'Hardened' },
  '250': { name: 'France', code: 'FR', iso3: 'FRA', region: 'Western Europe', defenseFleetStatus: 'Hardened' },
  '528': { name: 'Netherlands', code: 'NL', iso3: 'NLD', region: 'Western Europe', defenseFleetStatus: 'Hardened' },
  '756': { name: 'Switzerland', code: 'CH', iso3: 'CHE', region: 'Western Europe', defenseFleetStatus: 'Hardened' },
  '056': { name: 'Belgium', code: 'BE', iso3: 'BEL', region: 'Western Europe', defenseFleetStatus: 'Hardened' },
  '724': { name: 'Spain', code: 'ES', iso3: 'ESP', region: 'Southern Europe', defenseFleetStatus: 'Active EDR' },
  '380': { name: 'Italy', code: 'IT', iso3: 'ITA', region: 'Southern Europe', defenseFleetStatus: 'Active EDR' },
  '620': { name: 'Portugal', code: 'PT', iso3: 'PRT', region: 'Southern Europe', defenseFleetStatus: 'Active EDR' },
  '300': { name: 'Greece', code: 'GR', iso3: 'GRC', region: 'Southern Europe', defenseFleetStatus: 'Monitoring' },
  '578': { name: 'Norway', code: 'NO', iso3: 'NOR', region: 'Nordic', defenseFleetStatus: 'Hardened' },
  '752': { name: 'Sweden', code: 'SE', iso3: 'SWE', region: 'Nordic', defenseFleetStatus: 'Hardened' },
  '246': { name: 'Finland', code: 'FI', iso3: 'FIN', region: 'Nordic', defenseFleetStatus: 'Hardened' },
  '208': { name: 'Denmark', code: 'DK', iso3: 'DNK', region: 'Nordic', defenseFleetStatus: 'Hardened' },
  '616': { name: 'Poland', code: 'PL', iso3: 'POL', region: 'Eastern Europe', defenseFleetStatus: 'Active EDR' },
  '804': { name: 'Ukraine', code: 'UA', iso3: 'UKR', region: 'Eastern Europe', defenseFleetStatus: 'High Risk' },
  '642': { name: 'Romania', code: 'RO', iso3: 'ROU', region: 'Eastern Europe', defenseFleetStatus: 'Active EDR' },
  '440': { name: 'Lithuania', code: 'LT', iso3: 'LTU', region: 'Baltic', defenseFleetStatus: 'Active EDR' },
  '428': { name: 'Latvia', code: 'LV', iso3: 'LVA', region: 'Baltic', defenseFleetStatus: 'Active EDR' },
  '233': { name: 'Estonia', code: 'EE', iso3: 'EST', region: 'Baltic', defenseFleetStatus: 'Hardened' },
  '392': { name: 'Japan', code: 'JP', iso3: 'JPN', region: 'East Asia', defenseFleetStatus: 'Hardened' },
  '410': { name: 'South Korea', code: 'KR', iso3: 'KOR', region: 'East Asia', defenseFleetStatus: 'Hardened' },
  '158': { name: 'Taiwan', code: 'TW', iso3: 'TWN', region: 'East Asia', defenseFleetStatus: 'Active EDR' },
  '156': { name: 'China', code: 'CN', iso3: 'CHN', region: 'East Asia', defenseFleetStatus: 'High Risk' },
  '643': { name: 'Russian Federation', code: 'RU', iso3: 'RUS', region: 'Eurasia', defenseFleetStatus: 'High Risk' },
  '702': { name: 'Singapore', code: 'SG', iso3: 'SGP', region: 'Southeast Asia', defenseFleetStatus: 'Hardened' },
  '458': { name: 'Malaysia', code: 'MY', iso3: 'MYS', region: 'Southeast Asia', defenseFleetStatus: 'Monitoring' },
  '360': { name: 'Indonesia', code: 'ID', iso3: 'IDN', region: 'Southeast Asia', defenseFleetStatus: 'Monitoring' },
  '764': { name: 'Thailand', code: 'TH', iso3: 'THA', region: 'Southeast Asia', defenseFleetStatus: 'Monitoring' },
  '704': { name: 'Vietnam', code: 'VN', iso3: 'VNM', region: 'Southeast Asia', defenseFleetStatus: 'Monitoring' },
  '608': { name: 'Philippines', code: 'PH', iso3: 'PHL', region: 'Southeast Asia', defenseFleetStatus: 'Monitoring' },
  '036': { name: 'Australia', code: 'AU', iso3: 'AUS', region: 'Oceania', defenseFleetStatus: 'Hardened' },
  '554': { name: 'New Zealand', code: 'NZ', iso3: 'NZL', region: 'Oceania', defenseFleetStatus: 'Hardened' },
  '356': { name: 'India', code: 'IN', iso3: 'IND', region: 'South Asia', defenseFleetStatus: 'Active EDR' },
  '682': { name: 'Saudi Arabia', code: 'SA', iso3: 'SAU', region: 'Middle East', defenseFleetStatus: 'Hardened' },
  '784': { name: 'United Arab Emirates', code: 'AE', iso3: 'ARE', region: 'Middle East', defenseFleetStatus: 'Hardened' },
  '376': { name: 'Israel', code: 'IL', iso3: 'ISR', region: 'Middle East', defenseFleetStatus: 'Hardened' },
  '792': { name: 'Turkey', code: 'TR', iso3: 'TUR', region: 'Middle East', defenseFleetStatus: 'Active EDR' },
  '364': { name: 'Iran', code: 'IR', iso3: 'IRN', region: 'Middle East', defenseFleetStatus: 'High Risk' },
  '196': { name: 'Cyprus', code: 'CY', iso3: 'CYP', region: 'Eastern Mediterranean', defenseFleetStatus: 'Active EDR' },
  '818': { name: 'Egypt', code: 'EG', iso3: 'EGY', region: 'North Africa', defenseFleetStatus: 'Active EDR' },
  '710': { name: 'South Africa', code: 'ZA', iso3: 'ZAF', region: 'Southern Africa', defenseFleetStatus: 'Active EDR' },
  '262': { name: 'Djibouti', code: 'DJ', iso3: 'DJI', region: 'Horn of Africa', defenseFleetStatus: 'Monitoring' },
  '076': { name: 'Brazil', code: 'BR', iso3: 'BRA', region: 'South America', defenseFleetStatus: 'Active EDR' },
  '032': { name: 'Argentina', code: 'AR', iso3: 'ARG', region: 'South America', defenseFleetStatus: 'Monitoring' },
  '152': { name: 'Chile', code: 'CL', iso3: 'CHL', region: 'South America', defenseFleetStatus: 'Active EDR' },
  '170': { name: 'Colombia', code: 'CO', iso3: 'COL', region: 'South America', defenseFleetStatus: 'Monitoring' }
};

export function getCountryMetadata(id: string | number): SovereignCountryMeta {
  const key = String(id).padStart(3, '0');
  if (COUNTRY_METADATA_BY_ID[key]) return COUNTRY_METADATA_BY_ID[key];
  if (COUNTRY_METADATA_BY_ID[String(id)]) return COUNTRY_METADATA_BY_ID[String(id)];
  return {
    name: `Sovereign Nation (${id})`,
    code: 'XX',
    iso3: 'UNK',
    region: 'Global',
    defenseFleetStatus: 'Monitoring'
  };
}

/**
 * Point-in-polygon raycasting algorithm
 */
function isPointInRing(point: [number, number], ring: [number, number][]): boolean {
  let inside = false;
  const [x, y] = point;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const xi = ring[i][0];
    const yi = ring[i][1];
    const xj = ring[j][0];
    const yj = ring[j][1];

    const intersect = ((yi > y) !== (yj > y)) && (x < ((xj - xi) * (y - yi)) / (yj - yi) + xi);
    if (intersect) inside = !inside;
  }
  return inside;
}

/**
 * Check if a [lng, lat] coordinate lies inside any factual landmass ring
 */
export function isCoordinateOnFactualLand(lng: number, lat: number): boolean {
  if (!factualWorldLand || !factualWorldLand.features) return false;
  const features = factualWorldLand.features;
  
  for (const feature of features) {
    if (feature.geometry.type === 'Polygon') {
      const rings = feature.geometry.coordinates;
      if (isPointInRing([lng, lat], rings[0])) {
        // check holes
        let inHole = false;
        for (let h = 1; h < rings.length; h++) {
          if (isPointInRing([lng, lat], rings[h])) {
            inHole = true;
            break;
          }
        }
        if (!inHole) return true;
      }
    } else if (feature.geometry.type === 'MultiPolygon') {
      for (const polygon of feature.geometry.coordinates) {
        if (isPointInRing([lng, lat], polygon[0])) {
          let inHole = false;
          for (let h = 1; h < polygon.length; h++) {
            if (isPointInRing([lng, lat], polygon[h])) {
              inHole = true;
              break;
            }
          }
          if (!inHole) return true;
        }
      }
    }
  }
  return false;
}

/**
 * Converts latitude & longitude into a 3D Cartesian vector [x, y, z] on a sphere
 */
export function latLngToSphereCoords(lat: number, lng: number, radius: number): [number, number, number] {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lng + 180) * (Math.PI / 180);
  const x = -(radius * Math.sin(phi) * Math.cos(theta));
  const z = radius * Math.sin(phi) * Math.sin(theta);
  const y = radius * Math.cos(phi);
  return [x, y, z];
}

/**
 * Extracts line segment pairs for Three.js LineSegments to draw razor-sharp factual 3D coastlines
 */
export function getFactualCoastlineSegments(radius: number): Float32Array {
  const positions: number[] = [];
  if (!factualWorldLand || !factualWorldLand.features) return new Float32Array(0);

  factualWorldLand.features.forEach((feature: any) => {
    const handleRing = (ring: [number, number][]) => {
      for (let i = 0; i < ring.length - 1; i++) {
        const [lng1, lat1] = ring[i];
        const [lng2, lat2] = ring[i + 1];

        const [x1, y1, z1] = latLngToSphereCoords(lat1, lng1, radius);
        const [x2, y2, z2] = latLngToSphereCoords(lat2, lng2, radius);

        positions.push(x1, y1, z1, x2, y2, z2);
      }
    };

    if (feature.geometry.type === 'Polygon') {
      feature.geometry.coordinates.forEach(handleRing);
    } else if (feature.geometry.type === 'MultiPolygon') {
      feature.geometry.coordinates.forEach((poly: any) => poly.forEach(handleRing));
    }
  });

  return new Float32Array(positions);
}

/**
 * Extract country border line segment pairs for Three.js LineSegments
 */
export function getFactualBorderSegments(radius: number): Float32Array {
  const positions: number[] = [];
  if (!factualCountryBorders || !factualCountryBorders.coordinates) return new Float32Array(0);

  factualCountryBorders.coordinates.forEach((lineString: [number, number][]) => {
    for (let i = 0; i < lineString.length - 1; i++) {
      const [lng1, lat1] = lineString[i];
      const [lng2, lat2] = lineString[i + 1];

      const [x1, y1, z1] = latLngToSphereCoords(lat1, lng1, radius);
      const [x2, y2, z2] = latLngToSphereCoords(lat2, lng2, radius);

      positions.push(x1, y1, z1, x2, y2, z2);
    }
  });

  return new Float32Array(positions);
}

/**
 * Generate factual land dot coordinates, guaranteed to sit on actual landmasses
 */
export function generateFactualLandDots(targetCount: number = 2600): { lat: number; lng: number }[] {
  const dots: { lat: number; lng: number }[] = [];

  // Representative weighted continental bounds for targeted uniform sampling
  const landSubregions = [
    // North America (US, Canada, Mexico)
    { minLat: 15, maxLat: 68, minLng: -130, maxLng: -60, quota: 580 },
    // South America
    { minLat: -54, maxLat: 12, minLng: -80, maxLng: -35, quota: 360 },
    // Europe & Scandinavia & Mediterranean
    { minLat: 36, maxLat: 70, minLng: -10, maxLng: 38, quota: 460 },
    // Africa & Madagascar
    { minLat: -34, maxLat: 36, minLng: -17, maxLng: 50, quota: 460 },
    // Asia (Eurasia, India, China, Japan, SE Asia)
    { minLat: 5, maxLat: 72, minLng: 40, maxLng: 145, quota: 620 },
    // Australia, NZ & Oceania
    { minLat: -46, maxLat: -10, minLng: 112, maxLng: 178, quota: 220 }
  ];

  for (const region of landSubregions) {
    let collected = 0;
    let attempts = 0;
    const maxAttempts = region.quota * 15;

    while (collected < region.quota && attempts < maxAttempts) {
      attempts++;
      const lat = region.minLat + Math.random() * (region.maxLat - region.minLat);
      const lng = region.minLng + Math.random() * (region.maxLng - region.minLng);

      if (isCoordinateOnFactualLand(lng, lat)) {
        dots.push({ lat, lng });
        collected++;
      }
    }
  }

  return dots;
}

/**
 * Cartographic educational reference data comparing map projections and geometric limitations
 */
export interface MapProjectionInfo {
  id: 'natural_earth' | 'mercator' | 'equirectangular' | 'orthographic';
  name: string;
  category: 'Compromise' | 'Conformal' | 'Equidistant / Plate Carrée' | 'Perspective Azimuthal';
  inventor: string;
  year: string;
  description: string;
  shapeDistortion: string;
  areaDistortion: string;
  distanceMetric: string;
  typicalUseCases: string;
  greenlandVsAfricaRatio: string;
}

export const MAP_PROJECTION_PROFILES: Record<string, MapProjectionInfo> = {
  natural_earth: {
    id: 'natural_earth',
    name: 'Natural Earth 1',
    category: 'Compromise',
    inventor: 'Tom Patterson / D3 Cartography',
    year: '2007',
    description: 'A pseudocylindrical compromise projection specifically designed for world thematic and cyber-telemetry maps, minimizing visual exaggeration of high-latitude regions.',
    shapeDistortion: 'Low to moderate; gently curved meridians maintain pleasing visual continental shapes.',
    areaDistortion: 'Low; avoids the massive polar inflation of Mercator while keeping continents proportional.',
    distanceMetric: 'Non-linear; accurate along the 0° Equator and prime meridian.',
    typicalUseCases: 'Modern web dashboards, global threat maps, television journalism, academic atlases.',
    greenlandVsAfricaRatio: 'Africa is ~14× larger than Greenland (accurately represented as visibly dominant).'
  },
  mercator: {
    id: 'mercator',
    name: 'Mercator Projection',
    category: 'Conformal',
    inventor: 'Gerardus Mercator',
    year: '1569',
    description: 'A cylindrical conformal projection that preserves angles and shapes locally, making rhumb lines (constant compass bearings) straight lines.',
    shapeDistortion: 'Zero local shape distortion; conformal at any infinitesimal point.',
    areaDistortion: 'Severe / Infinite at poles; area scales by 1 / cos²(latitude). At 60°N, area is magnified 4×; at 80°N, magnified 33×.',
    distanceMetric: 'Distorted dramatically away from the Equator.',
    typicalUseCases: 'Marine navigation, street-level city tiles (Google Maps / OSM Web Mercator EPSG:3857).',
    greenlandVsAfricaRatio: 'Greenland appears roughly the same size as Africa (in reality Africa is 14× larger!).'
  },
  equirectangular: {
    id: 'equirectangular',
    name: 'Equirectangular (Plate Carrée)',
    category: 'Equidistant / Plate Carrée',
    inventor: 'Marinus of Tyre / Ptolemy',
    year: 'c. 100 AD',
    description: 'Direct linear mapping of longitude to X and latitude to Y. The simplest mathematical projection, widely used in GPU shaders and GIS raster grids.',
    shapeDistortion: 'Heavily sheared near polar regions; rectangles become stretched horizontally.',
    areaDistortion: 'Magnified away from the equator by 1 / cos(latitude).',
    distanceMetric: 'True scale along the equator and all meridians.',
    typicalUseCases: 'Texture coordinates (UV mapping) in 3D WebGL, satellite raster files, raw coordinates.',
    greenlandVsAfricaRatio: 'Greenland appears roughly 3× larger than true proportional scale.'
  },
  orthographic: {
    id: 'orthographic',
    name: 'Orthographic 3D Globe',
    category: 'Perspective Azimuthal',
    inventor: 'Ancient Babylonian & Greek Astronomers (Hipparchus)',
    year: 'c. 150 BC',
    description: 'Perspective projection of the Earth viewed from infinite space distance. Represents exactly what a human or satellite camera sees from orbit.',
    shapeDistortion: 'Severe foreshortening at the perimeter disc horizon.',
    areaDistortion: 'Compressed toward edges; only 50% of the planetary hemisphere is visible at once.',
    distanceMetric: 'True radial distance only from the center tangent point.',
    typicalUseCases: 'Interactive 3D globes, astronaut flight paths, aerospace tracking, radar displays.',
    greenlandVsAfricaRatio: 'Physically proportional based on satellite viewing angle and 3D spherical geometry.'
  }
};

export const GEOGRAPHIC_FACTUALITY_EXPLANATION = {
  theoremTitle: "Gauss's Theorema Egregium & Unavoidable Flat Map Distortions",
  theoremExplanation: "In 1827, Carl Friedrich Gauss proved mathematically that a spherical surface (with constant positive Gaussian curvature K = 1/R²) cannot be flattened onto a Euclidean plane (with zero Gaussian curvature K = 0) without tearing, compressing, or stretching. Therefore, EVERY 2D map in existence is mathematically distorted in at least one property: Area, Shape, Distance, or Direction.",
  fourPillars: [
    {
      title: "1. The 2D Projection Compromise",
      detail: "No 2D map can simultaneously preserve true physical area AND true physical shape. A conformal map (like Mercator) preserves shapes but wildly inflates polar landmasses (making Greenland look larger than South America). An equal-area map (like Gall-Peters) preserves square kilometers but squishes continents into unnatural shapes. Compromise projections (like Natural Earth 1) strike a balanced aesthetic trade-off."
    },
    {
      title: "2. Vector Decimation & Cartographic Generalization",
      detail: "Raw geographic surveys (such as USGS or Natural Earth 1:10m) contain hundreds of millions of polygon vertices. If an application shipped uncompressed shapefiles, the web browser would freeze and require hundreds of megabytes of data. Digital web applications apply the Ramer-Douglas-Peucker algorithm to reduce vertex count (e.g., 110m resolution), naturally smoothing out subtle coastline fjords, sandbars, and small islets."
    },
    {
      title: "3. Digital Sphere vs. Real Geoid (WGS 84 Oblate Spheroid)",
      detail: "Digital 3D globes typically render a perfect mathematical sphere (radius R = 6,371 km). However, physical Earth rotates at ~1,670 km/h at the equator, creating centrifugal bulging. Under the WGS84 ellipsoid, Earth's equatorial radius is 6,378.137 km, while its polar radius is 6,356.752 km—a 21.385 km equatorial bulge! Furthermore, gravitational anomalies warp Earth into an irregular 'geoid' with localized sea level variations of up to ±100 meters."
    },
    {
      title: "4. Relief Scale Exaggeration",
      detail: "If Earth were the size of a standard 12-inch desk globe, Mount Everest (8,848 m) would rise only 0.16 millimeters above the surface, and the Mariana Trench (10,994 m) would dip only 0.2 millimeters—far smoother than a billiard ball. Any visual 3D terrain ridges seen in UI graphics are intentionally exaggerated by 500% to 2,000% so human eyes can perceive them."
    }
  ]
};
