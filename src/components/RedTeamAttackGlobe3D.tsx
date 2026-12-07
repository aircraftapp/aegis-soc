import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import * as d3 from 'd3';
import * as topojson from 'topojson-client';
import worldAtlas from 'world-atlas/countries-110m.json';
import {
  Globe2,
  Crosshair,
  ShieldCheck,
  AlertTriangle,
  XCircle,
  ChevronDown,
  ChevronUp,
  RotateCcw,
  Compass,
  Play,
  Pause,
  Gauge,
  Waves,
} from 'lucide-react';

export interface GlobeKillChainStep {
  id: string;
  order: number;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  defenseLayer: string;
  verdict: 'PENDING' | 'RUNNING' | 'BLOCKED' | 'DETECTED' | 'BYPASSED';
  observedMttdSec: number | null;
  telemetryNote: string;
  targetEnclave?: 'frankfurt' | 'paris' | 'stockholm' | 'lyon' | 'zurich' | 'luxembourg';
  flowSpeedMbps?: number;
}

interface RedTeamAttackGlobe3DProps {
  profileId: string;
  profileCodeName: string;
  actorGroup: string;
  targetScope: string;
  steps: GlobeKillChainStep[];
  activeStepIndex: number;
  isRunning: boolean;
  onLaunchSimulation: () => void;
}

interface GeoPoint {
  id: string;
  name: string;
  region: string;
  role: 'ORIGIN' | 'RELAY' | 'TARGET';
  lat: number;
  lon: number;
  detail: string;
}

interface KillChainRouteSpec {
  origin: GeoPoint;
  relay: GeoPoint;
  targets: GeoPoint[];
}

const SOVEREIGN_TARGETS: Record<string, GeoPoint> = {
  frankfurt: {
    id: 'tgt-fra',
    name: 'Frankfurt Tier-0 Enclave',
    region: 'DE · EU Sovereign',
    role: 'TARGET',
    lat: 50.11,
    lon: 8.68,
    detail: 'OpenBSD PF + eBPF/XDP Perimeter & PostgreSQL 16 Vault',
  },
  paris: {
    id: 'tgt-par',
    name: 'Paris SecNumCloud Core',
    region: 'FR · EU Sovereign',
    role: 'TARGET',
    lat: 48.85,
    lon: 2.35,
    detail: 'ZTNA Policy Decision Quorum & NSX-T Distributed Firewall',
  },
  stockholm: {
    id: 'tgt-sto',
    name: 'Stockholm Zero-Trust Leaf',
    region: 'SE · Nordic Enclave',
    role: 'TARGET',
    lat: 59.33,
    lon: 18.07,
    detail: 'Kubernetes eBPF LSM Workload Cluster & SPIFFE CA',
  },
  lyon: {
    id: 'tgt-lyo',
    name: 'Lyon Purdue L2 OT/SCADA',
    region: 'FR · OT/ICS Enclave',
    role: 'TARGET',
    lat: 45.76,
    lon: 4.84,
    detail: '1-Way Optical Data Diode & Modbus/OPC-UA Historian',
  },
  zurich: {
    id: 'tgt-zrh',
    name: 'Zurich Clearing API Gateway',
    region: 'CH · Financial Core',
    role: 'TARGET',
    lat: 47.37,
    lon: 8.54,
    detail: 'NSX Advanced ALB WAF & GraphQL Telemetry Plane',
  },
  luxembourg: {
    id: 'tgt-lux',
    name: 'Luxembourg WORM Ledger',
    region: 'LU · DORA Archive',
    role: 'TARGET',
    lat: 49.61,
    lon: 6.13,
    detail: 'SLH-DSA Signed Immutable Audit Vault & PITR Standby',
  },
};

const PROFILE_GEO_ROUTES: Record<string, KillChainRouteSpec> = {
  'apt29-midnight': {
    origin: {
      id: 'orig-apt29',
      name: 'Emulated C2 Staging Cluster',
      region: 'Eastern Europe Simulation Node',
      role: 'ORIGIN',
      lat: 55.75,
      lon: 37.62,
      detail: 'APT29 OAuth/OIDC token spray & domain-fronting infrastructure',
    },
    relay: {
      id: 'relay-apt29',
      name: 'Compromised Edge Proxy Relay',
      region: 'North Atlantic Transit Node',
      role: 'RELAY',
      lat: 64.15,
      lon: -21.94,
      detail: 'Low-jitter TLS 1.3 fronting & SSH pivot staging hop',
    },
    targets: [
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.paris,
      SOVEREIGN_TARGETS.stockholm,
      SOVEREIGN_TARGETS.luxembourg,
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.paris,
    ],
  },
  'volt-typhoon-ot': {
    origin: {
      id: 'orig-volt',
      name: 'Emulated LOTL Botnet Mesh',
      region: 'East Asia Simulation Node',
      role: 'ORIGIN',
      lat: 31.23,
      lon: 121.47,
      detail: 'SOHO router mesh pre-positioning & DNS TXT tunnel controller',
    },
    relay: {
      id: 'relay-volt',
      name: 'Hijacked Edge Appliance Mesh',
      region: 'Singapore Transit Relay',
      role: 'RELAY',
      lat: 1.35,
      lon: 103.82,
      detail: 'Living-off-the-land portproxy & VPN hijack relay',
    },
    targets: [
      SOVEREIGN_TARGETS.lyon,
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.lyon,
      SOVEREIGN_TARGETS.paris,
      SOVEREIGN_TARGETS.lyon,
      SOVEREIGN_TARGETS.zurich,
    ],
  },
  'ransomhub-worm': {
    origin: {
      id: 'orig-rhub',
      name: 'Emulated Affiliate Ransomware C2',
      region: 'Eurasia Simulation Node',
      role: 'ORIGIN',
      lat: 43.24,
      lon: 76.89,
      detail: 'Double-extortion CI/CD dropper & rogue WireGuard collector',
    },
    relay: {
      id: 'relay-rhub',
      name: 'Bulletproof Hosting Dropzone',
      region: 'Amsterdam Transit Node',
      role: 'RELAY',
      lat: 52.37,
      lon: 4.89,
      detail: 'Artifact staging mirror & encrypted exfil bucket',
    },
    targets: [
      SOVEREIGN_TARGETS.stockholm,
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.luxembourg,
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.paris,
      SOVEREIGN_TARGETS.luxembourg,
    ],
  },
  'fin7-graphql-api': {
    origin: {
      id: 'orig-fin7',
      name: 'Emulated API Intrusion Cell',
      region: 'North America Simulation Node',
      role: 'ORIGIN',
      lat: 40.71,
      lon: -74.01,
      detail: 'Automated GraphQL batching & HTTP/2 rapid-reset bot cluster',
    },
    relay: {
      id: 'relay-fin7',
      name: 'Cloud Proxy Anonymizer',
      region: 'Dublin Transit Node',
      role: 'RELAY',
      lat: 53.35,
      lon: -6.26,
      detail: 'Rotating JWT replay & BOLA scanner egress pool',
    },
    targets: [
      SOVEREIGN_TARGETS.zurich,
      SOVEREIGN_TARGETS.paris,
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.zurich,
      SOVEREIGN_TARGETS.luxembourg,
      SOVEREIGN_TARGETS.zurich,
    ],
  },
  'custom-builder-chain': {
    origin: {
      id: 'orig-custom',
      name: 'Emulated Red Team Harness',
      region: 'North Atlantic Test Origin',
      role: 'ORIGIN',
      lat: 51.51,
      lon: -0.13,
      detail: 'Custom MITRE ATT&CK Scenario Builder emulated traffic ingress source',
    },
    relay: {
      id: 'relay-custom',
      name: 'Edge Transit Inspection Hop',
      region: 'Brussels Relay Node',
      role: 'RELAY',
      lat: 50.85,
      lon: 4.35,
      detail: 'Synthetic telemetry relay for multi-stage sovereign enclave validation',
    },
    targets: [
      SOVEREIGN_TARGETS.frankfurt,
      SOVEREIGN_TARGETS.stockholm,
      SOVEREIGN_TARGETS.paris,
      SOVEREIGN_TARGETS.luxembourg,
      SOVEREIGN_TARGETS.zurich,
      SOVEREIGN_TARGETS.lyon,
    ],
  },
};

const GLOBE_RADIUS = 1.65;

// Reusable scratch math objects outside render loops (zero GC churn)
const _scratchVec = new THREE.Vector3();
const _scratchTargetPos = new THREE.Vector3();
const _scratchUp = new THREE.Vector3(0, 1, 0);
const _scratchQuat = new THREE.Quaternion();

function latLonToVector3(lat: number, lon: number, radius: number, out = new THREE.Vector3()): THREE.Vector3 {
  const phi = THREE.MathUtils.degToRad(90 - lat);
  const theta = THREE.MathUtils.degToRad(lon + 180);
  const x = -radius * Math.sin(phi) * Math.cos(theta);
  const y = radius * Math.cos(phi);
  const z = radius * Math.sin(phi) * Math.sin(theta);
  return out.set(x, y, z);
}

function getVerdictHex(verdict: GlobeKillChainStep['verdict']): number {
  switch (verdict) {
    case 'BLOCKED':
      return 0x10b981;
    case 'DETECTED':
      return 0xf59e0b;
    case 'BYPASSED':
      return 0xef4444;
    case 'RUNNING':
      return 0x22d3ee;
    default:
      return 0x38bdf8;
  }
}

function buildD3GlobeTextures(): { colorMap: THREE.CanvasTexture; bumpMap: THREE.CanvasTexture } {
  const width = 2048;
  const height = 1024;

  const colorCanvas = document.createElement('canvas');
  colorCanvas.width = width;
  colorCanvas.height = height;
  const ctx = colorCanvas.getContext('2d')!;

  const bumpCanvas = document.createElement('canvas');
  bumpCanvas.width = width;
  bumpCanvas.height = height;
  const bCtx = bumpCanvas.getContext('2d')!;

  // Deep dark ocean slate background
  const oceanGrad = ctx.createLinearGradient(0, 0, 0, height);
  oceanGrad.addColorStop(0, '#07101f');
  oceanGrad.addColorStop(0.5, '#091529');
  oceanGrad.addColorStop(1, '#060d1a');
  ctx.fillStyle = oceanGrad;
  ctx.fillRect(0, 0, width, height);

  bCtx.fillStyle = '#181818';
  bCtx.fillRect(0, 0, width, height);

  // D3 Equirectangular projection aligned to Three.js SphereGeometry UV layout
  const projection = d3
    .geoEquirectangular()
    .scale(width / (2 * Math.PI))
    .translate([width / 2, height / 2]);

  const path = d3.geoPath(projection, ctx);
  const bumpPath = d3.geoPath(projection, bCtx);

  // Lat/Lon Graticule via D3
  const graticule = d3.geoGraticule10();
  ctx.beginPath();
  path(graticule);
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.10)';
  ctx.lineWidth = 0.9;
  ctx.stroke();

  // Countries via topojson-client + world-atlas
  const atlasObj = worldAtlas as unknown as {
    objects: { countries: Parameters<typeof topojson.feature>[1] };
  };
  const countriesFeature = topojson.feature(
    worldAtlas as unknown as Parameters<typeof topojson.feature>[0],
    atlasObj.objects.countries
  );

  ctx.beginPath();
  path(countriesFeature as d3.GeoPermissibleObjects);
  ctx.fillStyle = '#14243d';
  ctx.fill();
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.34)';
  ctx.lineWidth = 1.1;
  ctx.stroke();

  // Subtle bump elevation for landmasses
  bCtx.beginPath();
  bumpPath(countriesFeature as d3.GeoPermissibleObjects);
  bCtx.fillStyle = '#707070';
  bCtx.fill();

  // Highlight EU Sovereign Zone perimeter halo on map texture
  const euBox = projection([10, 50]);
  if (euBox) {
    const radGrad = ctx.createRadialGradient(euBox[0], euBox[1], 8, euBox[0], euBox[1], 130);
    radGrad.addColorStop(0, 'rgba(34, 211, 238, 0.24)');
    radGrad.addColorStop(1, 'rgba(34, 211, 238, 0)');
    ctx.fillStyle = radGrad;
    ctx.beginPath();
    ctx.arc(euBox[0], euBox[1], 130, 0, Math.PI * 2);
    ctx.fill();
  }

  const colorMap = new THREE.CanvasTexture(colorCanvas);
  colorMap.colorSpace = THREE.SRGBColorSpace;
  colorMap.needsUpdate = true;

  const bumpMap = new THREE.CanvasTexture(bumpCanvas);
  bumpMap.needsUpdate = true;

  return { colorMap, bumpMap };
}

function createCompositeBeaconMarker(point: GeoPoint): THREE.Group {
  const group = new THREE.Group();
  const isTarget = point.role === 'TARGET';
  const isRelay = point.role === 'RELAY';
  const primaryColor = isTarget ? 0x22d3ee : isRelay ? 0xf59e0b : 0xef4444;
  const accentColor = isTarget ? 0x10b981 : isRelay ? 0xfbbf24 : 0xfca5a5;

  // 1. Primary silhouette: metallic plinth base
  const plinthGeo = new THREE.CylinderGeometry(0.036, 0.048, 0.022, isTarget ? 6 : 8);
  const plinthMat = new THREE.MeshStandardMaterial({
    color: 0x1e293b,
    metalness: 0.78,
    roughness: 0.28,
  });
  const plinth = new THREE.Mesh(plinthGeo, plinthMat);
  plinth.position.y = 0.011;
  group.add(plinth);

  // 2. Secondary silhouette: glowing beacon core column
  const coreGeo = isTarget
    ? new THREE.CylinderGeometry(0.014, 0.022, 0.095, 6)
    : new THREE.ConeGeometry(0.024, 0.095, 6);
  const coreMat = new THREE.MeshStandardMaterial({
    color: primaryColor,
    emissive: primaryColor,
    emissiveIntensity: 0.85,
    metalness: 0.25,
    roughness: 0.58,
  });
  const core = new THREE.Mesh(coreGeo, coreMat);
  core.position.y = 0.064;
  group.add(core);

  // 3. Accent detail: perimeter halo ring
  const ringGeo = new THREE.TorusGeometry(0.056, 0.0055, 8, 24);
  const ringMat = new THREE.MeshStandardMaterial({
    color: accentColor,
    emissive: accentColor,
    emissiveIntensity: 0.65,
    metalness: 0.4,
    roughness: 0.3,
  });
  const ring = new THREE.Mesh(ringGeo, ringMat);
  ring.rotation.x = Math.PI / 2;
  ring.position.y = 0.016;
  group.add(ring);

  // 4. Invisible simplified click hitbox for crisp raycasting (layer 1)
  const hitGeo = new THREE.SphereGeometry(0.09, 10, 10);
  const hitMat = new THREE.MeshBasicMaterial({ visible: false });
  const hitMesh = new THREE.Mesh(hitGeo, hitMat);
  hitMesh.position.y = 0.05;
  hitMesh.layers.set(1);
  hitMesh.userData = { geoPoint: point };
  group.add(hitMesh);

  // Orient outward along surface normal
  const surfacePos = latLonToVector3(point.lat, point.lon, GLOBE_RADIUS);
  group.position.copy(surfacePos);
  const normal = surfacePos.clone().normalize();
  _scratchQuat.setFromUnitVectors(_scratchUp, normal);
  group.quaternion.copy(_scratchQuat);

  return group;
}

function buildD3GreatCircleCurve(
  from: { lat: number; lon: number },
  to: { lat: number; lon: number },
  arcLift: number
): THREE.CatmullRomCurve3 {
  const interp = d3.geoInterpolate([from.lon, from.lat], [to.lon, to.lat]);
  const samples = 52;
  const points: THREE.Vector3[] = [];
  for (let i = 0; i <= samples; i++) {
    const t = i / samples;
    const [lon, lat] = interp(t);
    const elevation = Math.sin(Math.PI * t) * arcLift;
    points.push(latLonToVector3(lat, lon, GLOBE_RADIUS + 0.015 + elevation));
  }
  return new THREE.CatmullRomCurve3(points);
}

// Custom WebGL GLSL animated flow-tube shader visualizing directional speed & packet bursts
function createAnimatedFlowTubeMaterial(
  colorHex: number,
  speed: number,
  density: number,
  baseOpacity: number,
  highlight: number
): THREE.ShaderMaterial {
  const baseColor = new THREE.Color(colorHex);
  const brightHead = baseColor.clone().lerp(new THREE.Color(0xffffff), 0.65);
  return new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uSpeed: { value: speed },
      uDensity: { value: density },
      uBaseOpacity: { value: baseOpacity },
      uHighlight: { value: highlight },
      uColor: { value: baseColor },
      uHeadColor: { value: brightHead },
    },
    vertexShader: `
      varying vec2 vUv;
      void main() {
        vUv = uv;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: `
      uniform float uTime;
      uniform float uSpeed;
      uniform float uDensity;
      uniform float uBaseOpacity;
      uniform float uHighlight;
      uniform vec3 uColor;
      uniform vec3 uHeadColor;
      varying vec2 vUv;

      void main() {
        // Directional wave moving from 0.0 (origin) -> 1.0 (target)
        float phase = fract(vUv.x * uDensity - uTime * uSpeed);
        // Comet trail: sharp leading edge at phase near 0.92, trailing wake down to 0.35
        float trail = smoothstep(0.28, 0.94, phase) * (1.0 - smoothstep(0.94, 1.0, phase));
        float head = smoothstep(0.86, 0.95, phase) * (1.0 - smoothstep(0.95, 1.0, phase));
        float endFade = smoothstep(0.0, 0.06, vUv.x) * (1.0 - smoothstep(0.94, 1.0, vUv.x));

        vec3 col = mix(uColor, uHeadColor, clamp(head * 0.95 + uHighlight * 0.15, 0.0, 1.0));
        float alpha = (uBaseOpacity * 0.42 + trail * (0.55 + uHighlight * 0.35) + head * 0.45) * endFade;
        gl_FragColor = vec4(col * (1.0 + head * 0.75), clamp(alpha, 0.0, 0.98));
      }
    `,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
}

// Custom WebGL GLSL animated dashed directional line layered over each great-circle route
function createAnimatedFlowLine(
  curve: THREE.CatmullRomCurve3,
  colorHex: number,
  speed: number,
  dashCount: number,
  opacity: number
): { line: THREE.Line; material: THREE.ShaderMaterial } {
  const sampleCount = 72;
  const pts = curve.getPoints(sampleCount);
  const positions = new Float32Array((sampleCount + 1) * 3);
  const progress = new Float32Array(sampleCount + 1);
  for (let i = 0; i <= sampleCount; i++) {
    // Lift slightly outward along radial vector so line sits cleanly above tube
    const p = pts[i];
    const len = p.length();
    const scale = (len + 0.014) / Math.max(0.001, len);
    positions[i * 3] = p.x * scale;
    positions[i * 3 + 1] = p.y * scale;
    positions[i * 3 + 2] = p.z * scale;
    progress[i] = i / sampleCount;
  }

  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  geometry.setAttribute('aProgress', new THREE.BufferAttribute(progress, 1));

  const lineColor = new THREE.Color(colorHex).lerp(new THREE.Color(0xe0f2fe), 0.35);
  const material = new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uSpeed: { value: speed },
      uDashCount: { value: dashCount },
      uOpacity: { value: opacity },
      uColor: { value: lineColor },
    },
    vertexShader: `
      attribute float aProgress;
      varying float vProgress;
      void main() {
        vProgress = aProgress;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: `
      uniform float uTime;
      uniform float uSpeed;
      uniform float uDashCount;
      uniform float uOpacity;
      uniform vec3 uColor;
      varying float vProgress;

      void main() {
        float flow = fract(vProgress * uDashCount - uTime * uSpeed);
        float dash = smoothstep(0.42, 0.72, flow) * (1.0 - smoothstep(0.88, 0.98, flow));
        float edgeMask = smoothstep(0.0, 0.05, vProgress) * (1.0 - smoothstep(0.95, 1.0, vProgress));
        float alpha = dash * uOpacity * edgeMask;
        if (alpha < 0.03) discard;
        gl_FragColor = vec4(uColor, alpha);
      }
    `,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });

  return { line: new THREE.Line(geometry, material), material };
}

function resolveStepTarget(
  step: GlobeKillChainStep | undefined,
  idx: number,
  routeSpec: KillChainRouteSpec
): GeoPoint {
  if (step?.targetEnclave && SOVEREIGN_TARGETS[step.targetEnclave]) {
    return SOVEREIGN_TARGETS[step.targetEnclave];
  }
  return routeSpec.targets[idx % routeSpec.targets.length] || SOVEREIGN_TARGETS.frankfurt;
}

function getStepFlowMbps(step: GlobeKillChainStep | undefined, idx: number): number {
  if (step?.flowSpeedMbps && step.flowSpeedMbps > 0) return step.flowSpeedMbps;
  const defaults = [640, 420, 310, 520, 390, 840];
  return defaults[idx % defaults.length];
}

export const RedTeamAttackGlobe3D: React.FC<RedTeamAttackGlobe3DProps> = ({
  profileId,
  profileCodeName,
  actorGroup,
  targetScope,
  steps,
  activeStepIndex,
  isRunning,
  onLaunchSimulation,
}) => {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [dockExpanded, setDockExpanded] = useState(true);
  const [autoRotateEnabled, setAutoRotateEnabled] = useState(true);
  const [selectedStepIdx, setSelectedStepIdx] = useState<number>(0);
  const [inspectedNode, setInspectedNode] = useState<GeoPoint | null>(null);
  const [cameraPreset, setCameraPreset] = useState<'europe' | 'global' | 'active_hop'>('europe');
  const [flowSpeedMultiplier, setFlowSpeedMultiplier] = useState<number>(1);
  const [flowDensityMode, setFlowDensityMode] = useState<'standard' | 'dense'>('standard');

  const routeSpec = useMemo(
    () => PROFILE_GEO_ROUTES[profileId] || PROFILE_GEO_ROUTES['custom-builder-chain'],
    [profileId]
  );

  // Sync selected step with live running step index
  useEffect(() => {
    if (activeStepIndex >= 0 && activeStepIndex < steps.length) {
      setSelectedStepIdx(activeStepIndex);
    }
  }, [activeStepIndex, steps.length]);

  // Clamp selectedStepIdx when switching to a shorter custom chain
  useEffect(() => {
    if (steps.length > 0 && selectedStepIdx >= steps.length) {
      setSelectedStepIdx(0);
    }
  }, [steps.length, selectedStepIdx]);

  // Keep refs to dynamic props so WebGL scene never tears down on state updates
  const dynamicStateRef = useRef({
    routeSpec,
    steps,
    activeStepIndex,
    selectedStepIdx,
    isRunning,
    autoRotateEnabled,
    cameraPreset,
    flowSpeedMultiplier,
    flowDensityMode,
  });
  dynamicStateRef.current = {
    routeSpec,
    steps,
    activeStepIndex,
    selectedStepIdx,
    isRunning,
    autoRotateEnabled,
    cameraPreset,
    flowSpeedMultiplier,
    flowDensityMode,
  };

  // Trigger camera transition callback exposed from Three.js effect
  const cameraCommandRef = useRef<((preset: 'europe' | 'global' | 'active_hop', focusLatLon?: [number, number]) => void) | null>(null);
  const rebuildRoutesRef = useRef<(() => void) | null>(null);

  // Rebuild arcs & markers cleanly whenever adversary profile, step verdicts, or flow density change
  useEffect(() => {
    rebuildRoutesRef.current?.();
  }, [routeSpec, steps, activeStepIndex, selectedStepIdx, flowDensityMode]);

  // Smooth camera preset transition
  useEffect(() => {
    if (cameraPreset === 'active_hop') {
      const target = resolveStepTarget(steps[selectedStepIdx], selectedStepIdx, routeSpec);
      cameraCommandRef.current?.('active_hop', [
        (routeSpec.origin.lat + target.lat) * 0.5,
        (routeSpec.origin.lon + target.lon) * 0.5,
      ]);
    } else {
      cameraCommandRef.current?.(cameraPreset);
    }
  }, [cameraPreset, selectedStepIdx, routeSpec, steps]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // Detect software WebGL renderer (per threejs skill)
    const isSoftwareGl = (() => {
      const probe = document.createElement('canvas').getContext('webgl2');
      if (!probe) return true;
      const ext = probe.getExtension('WEBGL_debug_renderer_info');
      const param = ext ? ext.UNMASKED_RENDERER_WEBGL : probe.RENDERER;
      const gpu = String(probe.getParameter(param));
      probe.getExtension('WEBGL_lose_context')?.loseContext();
      return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
    })();

    const width = Math.max(320, container.clientWidth);
    const height = Math.max(380, container.clientHeight || 430);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x060c18);
    scene.fog = new THREE.FogExp2(0x060c18, 0.085);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    // Start focused on Europe Sovereign Enclave
    const europeStart = latLonToVector3(49, 10, 4.35);
    camera.position.copy(europeStart);

    const renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.setSize(width, height);
    renderer.shadowMap.enabled = false;

    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    // Procedural studio environment reflection
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTex = pmremGenerator.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;
    pmremGenerator.dispose();

    // Warm/cool 3-point rig
    const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x0f172a, 0.9);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff1dc, 1.55);
    keyLight.position.set(5, 4, 5);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x22d3ee, 0.9);
    rimLight.position.set(-5, 2, -4);
    scene.add(rimLight);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enablePan = false;
    controls.minDistance = 2.65;
    controls.maxDistance = 7.2;
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.autoRotate = false;

    // 1. Earth Globe Sphere with D3.js Cartography Texture
    const { colorMap, bumpMap } = buildD3GlobeTextures();
    const maxAniso = renderer.capabilities.getMaxAnisotropy();
    colorMap.anisotropy = maxAniso;
    bumpMap.anisotropy = maxAniso;

    const globeGeo = new THREE.SphereGeometry(GLOBE_RADIUS, 64, 48);
    const globeMat = new THREE.MeshStandardMaterial({
      map: colorMap,
      bumpMap,
      bumpScale: 0.025,
      roughness: 0.68,
      metalness: 0.18,
    });
    const globeMesh = new THREE.Mesh(globeGeo, globeMat);
    scene.add(globeMesh);

    // 2. Subtle Atmospheric Rim Shell
    const atmoGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.032, 48, 36);
    const atmoMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.075,
      side: THREE.BackSide,
      depthWrite: false,
    });
    const atmoMesh = new THREE.Mesh(atmoGeo, atmoMat);
    scene.add(atmoMesh);

    // 3. Orbital Sovereign Reference Ring (subtle equatorial telemetry ring)
    const orbitRingGeo = new THREE.TorusGeometry(GLOBE_RADIUS * 1.18, 0.003, 8, 96);
    const orbitRingMat = new THREE.MeshBasicMaterial({
      color: 0x1e3a5f,
      transparent: true,
      opacity: 0.55,
    });
    const orbitRing = new THREE.Mesh(orbitRingGeo, orbitRingMat);
    orbitRing.rotation.x = Math.PI / 2;
    scene.add(orbitRing);

    // 4. Instanced Ambient Starfield (>20 repeated points -> InstancedMesh per skill)
    const starCount = 160;
    const starGeo = new THREE.OctahedronGeometry(0.018, 0);
    const starMat = new THREE.MeshBasicMaterial({ color: 0x64748b });
    const starsMesh = new THREE.InstancedMesh(starGeo, starMat, starCount);
    const dummyMatrix = new THREE.Matrix4();
    const starPos = new THREE.Vector3();
    for (let i = 0; i < starCount; i++) {
      const u = (i * 0.6180339887) % 1;
      const v = ((i * 37) % 97) / 97;
      const theta = 2 * Math.PI * u;
      const phi = Math.acos(2 * v - 1);
      const r = 11 + (i % 7) * 1.1;
      starPos.set(r * Math.sin(phi) * Math.cos(theta), r * Math.cos(phi), r * Math.sin(phi) * Math.sin(theta));
      dummyMatrix.makeTranslation(starPos.x, starPos.y, starPos.z);
      starsMesh.setMatrixAt(i, dummyMatrix);
    }
    starsMesh.computeBoundingSphere();
    scene.add(starsMesh);

    // Dynamic group for markers, arcs, and animated attack pulse orbs
    const overlayGroup = new THREE.Group();
    scene.add(overlayGroup);

    interface ActivePulseTrack {
      curve: THREE.CatmullRomCurve3;
      orb: THREE.Mesh;
      phaseOffset: number;
      baseSpeed: number;
      active: boolean;
    }

    interface AnimatedShaderEntry {
      material: THREE.ShaderMaterial;
      baseSpeed: number;
    }

    let pulseTracks: ActivePulseTrack[] = [];
    let animatedShaders: AnimatedShaderEntry[] = [];
    let raycastTargets: THREE.Object3D[] = [];

    const clearOverlayGroup = () => {
      while (overlayGroup.children.length > 0) {
        const child = overlayGroup.children[0];
        overlayGroup.remove(child);
        child.traverse((obj) => {
          const maybeRenderable = obj as THREE.Mesh | THREE.Line;
          if ((obj as THREE.Mesh).isMesh || (obj as THREE.Line).isLine) {
            maybeRenderable.geometry?.dispose();
            if (Array.isArray(maybeRenderable.material)) {
              maybeRenderable.material.forEach((mat) => mat.dispose());
            } else {
              maybeRenderable.material?.dispose();
            }
          }
        });
      }
      pulseTracks = [];
      animatedShaders = [];
      raycastTargets = [];
    };

    const rebuildRoutes = () => {
      clearOverlayGroup();
      const {
        routeSpec: rSpec,
        steps: curSteps,
        activeStepIndex: actIdx,
        selectedStepIdx: selIdx,
        flowDensityMode: densityMode,
      } = dynamicStateRef.current;

      const densityFactor = densityMode === 'dense' ? 1.85 : 1.0;

      // Deduplicated markers (Origin + Relay + Sovereign Targets from steps)
      const uniquePoints = new Map<string, GeoPoint>();
      uniquePoints.set(rSpec.origin.id, rSpec.origin);
      uniquePoints.set(rSpec.relay.id, rSpec.relay);
      curSteps.forEach((s, idx) => {
        const tgt = resolveStepTarget(s, idx, rSpec);
        uniquePoints.set(tgt.id, tgt);
      });
      if (curSteps.length === 0) {
        rSpec.targets.forEach((t) => uniquePoints.set(t.id, t));
      }

      uniquePoints.forEach((pt) => {
        const marker = createCompositeBeaconMarker(pt);
        overlayGroup.add(marker);
        marker.traverse((obj) => {
          if (obj.userData?.geoPoint) {
            raycastTargets.push(obj);
          }
        });
      });

      // Stage 0 ingress arc: Origin -> Transit Relay (WebGL animated shader tube + dashed line)
      const ingressCurve = buildD3GreatCircleCurve(rSpec.origin, rSpec.relay, 0.54);
      const ingressTubeGeo = new THREE.TubeGeometry(ingressCurve, 52, 0.0105, 8, false);
      const ingressTubeMat = createAnimatedFlowTubeMaterial(
        0xef4444,
        0.52,
        2.2 * densityFactor,
        0.82,
        0.7
      );
      overlayGroup.add(new THREE.Mesh(ingressTubeGeo, ingressTubeMat));
      animatedShaders.push({ material: ingressTubeMat, baseSpeed: 0.52 });

      const ingressLine = createAnimatedFlowLine(
        ingressCurve,
        0xfca5a5,
        0.74,
        5.0 * densityFactor,
        0.92
      );
      overlayGroup.add(ingressLine.line);
      animatedShaders.push({ material: ingressLine.material, baseSpeed: 0.74 });

      const ingressOrb = new THREE.Mesh(
        new THREE.SphereGeometry(0.026, 12, 12),
        new THREE.MeshBasicMaterial({ color: 0xfca5a5 })
      );
      overlayGroup.add(ingressOrb);
      pulseTracks.push({
        curve: ingressCurve,
        orb: ingressOrb,
        phaseOffset: 0,
        baseSpeed: 0.36,
        active: true,
      });

      // Kill-chain animated WebGL flow lines for each MITRE ATT&CK step
      curSteps.forEach((step, idx) => {
        const toTarget = resolveStepTarget(step, idx, rSpec);
        const prevTarget =
          idx === 0 ? rSpec.relay : resolveStepTarget(curSteps[idx - 1], idx - 1, rSpec);
        const sameSpot = prevTarget.id === toTarget.id;
        const arcFrom = sameSpot ? rSpec.relay : prevTarget;
        const lift = sameSpot ? 0.39 + idx * 0.045 : idx === 0 ? 0.45 : 0.25 + (idx % 3) * 0.075;

        const curve = buildD3GreatCircleCurve(arcFrom, toTarget, lift);
        const isHighlighted = idx === actIdx || idx === selIdx;
        const hex = getVerdictHex(step.verdict);

        // Scale WebGL flow velocity directly from simulated traffic flow Mbps
        const mbps = getStepFlowMbps(step, idx);
        const velocityNorm = Math.max(0.28, Math.min(1.45, mbps / 460));
        const activeBoost = step.verdict === 'RUNNING' ? 1.55 : isHighlighted ? 1.2 : 1.0;
        const shaderSpeed = velocityNorm * activeBoost;

        const radius = isHighlighted ? 0.012 : 0.0072;
        const tubeGeo = new THREE.TubeGeometry(curve, 48, radius, 8, false);
        const tubeMat = createAnimatedFlowTubeMaterial(
          hex,
          shaderSpeed,
          (isHighlighted ? 2.6 : 1.8) * densityFactor,
          isHighlighted ? 0.92 : step.verdict === 'PENDING' ? 0.42 : 0.76,
          isHighlighted ? 1.0 : step.verdict === 'RUNNING' ? 0.95 : 0.35
        );
        overlayGroup.add(new THREE.Mesh(tubeGeo, tubeMat));
        animatedShaders.push({ material: tubeMat, baseSpeed: shaderSpeed });

        // Crisp elevated WebGL directional dash line along the exact great-circle curve
        const flowLine = createAnimatedFlowLine(
          curve,
          hex,
          shaderSpeed * 1.25,
          (isHighlighted ? 6.0 : 4.0) * densityFactor,
          isHighlighted ? 0.96 : step.verdict === 'PENDING' ? 0.45 : 0.8
        );
        overlayGroup.add(flowLine.line);
        animatedShaders.push({ material: flowLine.material, baseSpeed: shaderSpeed * 1.25 });

        const orb = new THREE.Mesh(
          new THREE.SphereGeometry(isHighlighted ? 0.028 : 0.019, 10, 10),
          new THREE.MeshBasicMaterial({ color: hex })
        );
        overlayGroup.add(orb);
        pulseTracks.push({
          curve,
          orb,
          phaseOffset: (idx * 0.17) % 1,
          baseSpeed: Math.max(0.22, velocityNorm * 0.48 * activeBoost),
          active: step.verdict !== 'PENDING' || isHighlighted,
        });
      });
    };

    rebuildRoutesRef.current = rebuildRoutes;
    rebuildRoutes();

    // Smooth scripted camera target transitions (cancelled on user OrbitControls start)
    let scriptedCameraGoal: THREE.Vector3 | null = null;
    controls.addEventListener('start', () => {
      scriptedCameraGoal = null;
    });

    cameraCommandRef.current = (preset, focusLatLon) => {
      if (preset === 'europe') {
        scriptedCameraGoal = latLonToVector3(49, 10, 4.25);
      } else if (preset === 'global') {
        scriptedCameraGoal = latLonToVector3(26, 22, 5.45);
      } else if (preset === 'active_hop' && focusLatLon) {
        scriptedCameraGoal = latLonToVector3(focusLatLon[0], focusLatLon[1], 4.55);
      }
    };

    // Raycasting for clicking 3D beacons (layer 1)
    const raycaster = new THREE.Raycaster();
    raycaster.layers.set(1);
    const pointerNdc = new THREE.Vector2();

    const handlePointerClick = (ev: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointerNdc.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointerNdc.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointerNdc, camera);
      const hits = raycaster.intersectObjects(raycastTargets, false);
      if (hits.length > 0 && hits[0].object.userData?.geoPoint) {
        setInspectedNode(hits[0].object.userData.geoPoint as GeoPoint);
      }
    };
    renderer.domElement.addEventListener('click', handlePointerClick);

    // ResizeObserver for responsive viewport
    const resizeObserver = new ResizeObserver(() => {
      const w = Math.max(320, container.clientWidth);
      const h = Math.max(380, container.clientHeight || 430);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });
    resizeObserver.observe(container);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Animation loop with software-WebGL afterDraw pacing (per threejs skill)
    let disposed = false;
    let frameId = 0;
    const clock = new THREE.Clock();

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync ? gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0) : null;
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    const tick = () => {
      if (disposed) return;
      const dt = Math.min(clock.getDelta(), 0.08);
      const elapsed = clock.getElapsedTime();

      // Smooth damped camera preset transitions
      if (scriptedCameraGoal) {
        camera.position.x = THREE.MathUtils.damp(camera.position.x, scriptedCameraGoal.x, 4.2, dt);
        camera.position.y = THREE.MathUtils.damp(camera.position.y, scriptedCameraGoal.y, 4.2, dt);
        camera.position.z = THREE.MathUtils.damp(camera.position.z, scriptedCameraGoal.z, 4.2, dt);
        if (camera.position.distanceTo(scriptedCameraGoal) < 0.03) {
          scriptedCameraGoal = null;
        }
      } else if (!prefersReducedMotion && !isSoftwareGl && dynamicStateRef.current.autoRotateEnabled) {
        // Gentle orbital drift around globe Y-axis
        const rotAngle = dt * 0.12;
        const cosA = Math.cos(rotAngle);
        const sinA = Math.sin(rotAngle);
        const nx = camera.position.x * cosA + camera.position.z * sinA;
        const nz = -camera.position.x * sinA + camera.position.z * cosA;
        camera.position.x = nx;
        camera.position.z = nz;
      }

      // Advance animated WebGL line & flow-tube shaders + directional packet orbs
      const speedMult = dynamicStateRef.current.flowSpeedMultiplier;
      const shaderTime = prefersReducedMotion ? 0.4 : elapsed;
      for (let i = 0; i < animatedShaders.length; i++) {
        const entry = animatedShaders[i];
        entry.material.uniforms.uTime.value = shaderTime;
        entry.material.uniforms.uSpeed.value = entry.baseSpeed * speedMult;
      }

      for (let i = 0; i < pulseTracks.length; i++) {
        const track = pulseTracks[i];
        track.orb.visible = track.active;
        if (!track.active) continue;
        const t = prefersReducedMotion
          ? 0.65
          : (elapsed * track.baseSpeed * speedMult + track.phaseOffset) % 1;
        track.curve.getPointAt(t, _scratchVec);
        track.orb.position.copy(_scratchVec);
      }

      _scratchTargetPos.set(0, 0, 0);
      controls.target.copy(_scratchTargetPos);
      controls.update();
      renderer.render(scene, camera);

      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = window.requestAnimationFrame(tick);
      }
    };

    tick();

    return () => {
      disposed = true;
      window.cancelAnimationFrame(frameId);
      window.clearTimeout(frameId);
      resizeObserver.disconnect();
      renderer.domElement.removeEventListener('click', handlePointerClick);
      clearOverlayGroup();
      globeGeo.dispose();
      globeMat.dispose();
      colorMap.dispose();
      bumpMap.dispose();
      atmoGeo.dispose();
      atmoMat.dispose();
      orbitRingGeo.dispose();
      orbitRingMat.dispose();
      starGeo.dispose();
      starMat.dispose();
      envTex.dispose();
      controls.dispose();
      renderer.dispose();
    };
  }, []);

  const focusedStep = steps[selectedStepIdx] || steps[0];
  const focusedTarget = resolveStepTarget(focusedStep, selectedStepIdx, routeSpec);
  const focusedFlowMbps = getStepFlowMbps(focusedStep, selectedStepIdx);

  return (
    <section
      aria-label="3D Global Adversary Emulation Kill-Chain Globe"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Clean Header Bar (outside WebGL canvas) */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
              <Globe2 className="w-3.5 h-3.5" />
              3D Global Kill-Chain Theater (D3.js + WebGL Animated Flow Lines)
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">{profileCodeName}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-400">
              {routeSpec.origin.name} → {focusedTarget.name}
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            {actorGroup} — Emulated Attack Origins to Sovereign Infrastructure Targets
          </h2>
          <p className="text-xs text-slate-400">
            Directional WebGL flow shaders visualize traffic velocity and path progression across MITRE ATT&amp;CK hops. Drag to orbit, click any 3D beacon, or adjust flow speed below.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onLaunchSimulation}
            disabled={isRunning}
            className="px-3.5 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Crosshair className="w-3.5 h-3.5" />
            {isRunning ? 'Animating Live Kill-Chain...' : 'Replay 3D Kill-Chain'}
          </button>
        </div>
      </div>

      {/* Unobstructed 3D WebGL Viewport Container */}
      <div className="relative w-full h-[460px] bg-[#060c18]">
        {/* Isolated empty ref container for Three.js WebGL canvas */}
        <div ref={mountRef} className="w-full h-full" />

        {/* Minimal Top-Left Spec Readout (no backdrop-blur over WebGL) */}
        <div className="pointer-events-none absolute top-3 left-3 px-3 py-2 rounded-lg bg-slate-950/90 border border-slate-800 text-[11px] font-mono space-y-0.5 max-w-xs">
          <div className="text-slate-400">
            TARGET SCOPE: <span className="text-slate-100">{targetScope}</span>
          </div>
          {focusedStep && (
            <div className="text-cyan-300 font-semibold">
              Phase 0{focusedStep.order} · {focusedStep.techniqueId} ({focusedStep.tactic})
            </div>
          )}
          <div className="text-slate-300 tabular-nums">
            FLOW VELOCITY:{' '}
            <span className="text-emerald-400 font-semibold">
              {Math.round(focusedFlowMbps * flowSpeedMultiplier)} Mbps
            </span>{' '}
            <span className="text-slate-500">({flowSpeedMultiplier.toFixed(1)}x shader)</span>
          </div>
          <div className="flex items-center gap-3 text-[10px] pt-0.5">
            <span className="text-red-400">● Origin/Bypass</span>
            <span className="text-amber-400">● Relay/Alert</span>
            <span className="text-emerald-400">● Blocked</span>
            <span className="text-cyan-300">● Enclave</span>
          </div>
        </div>

        {/* Optional Clicked Beacon Inspection Toast (top-right, solid surface, dismissible) */}
        {inspectedNode && (
          <div className="absolute top-3 right-3 px-3.5 py-2.5 rounded-lg bg-slate-950/95 border border-cyan-500/50 text-xs max-w-xs space-y-1">
            <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
              <span
                className={
                  inspectedNode.role === 'TARGET'
                    ? 'text-cyan-300 font-semibold'
                    : inspectedNode.role === 'RELAY'
                    ? 'text-amber-300 font-semibold'
                    : 'text-red-400 font-semibold'
                }
              >
                {inspectedNode.role} · {inspectedNode.region}
              </span>
              <button
                type="button"
                onClick={() => setInspectedNode(null)}
                className="text-slate-400 hover:text-slate-100 text-[10px] cursor-pointer"
              >
                Close
              </button>
            </div>
            <div className="font-semibold text-slate-100">{inspectedNode.name}</div>
            <div className="text-[11px] text-slate-400 leading-snug">{inspectedNode.detail}</div>
            <div className="font-mono text-[10px] text-slate-500 tabular-nums">
              {inspectedNode.lat.toFixed(2)}°N, {inspectedNode.lon.toFixed(2)}°E
            </div>
          </div>
        )}

        {/* Collapsible Unified Bottom Control Dock (zero viewport center occlusion, no backdrop-filter) */}
        <div className="absolute bottom-3 left-1/2 -translate-x-1/2 w-[min(920px,95%)] flex flex-col items-center">
          <button
            type="button"
            onClick={() => setDockExpanded((v) => !v)}
            className="px-3 py-1 rounded-t-lg bg-slate-950/95 border border-b-0 border-slate-700 text-[11px] font-mono text-slate-300 hover:text-cyan-300 flex items-center gap-1.5 cursor-pointer"
          >
            {dockExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronUp className="w-3 h-3" />}
            {dockExpanded ? 'Hide Kill-Chain & Flow Controls' : 'Show Kill-Chain & Flow Controls'}
          </button>

          {dockExpanded && (
            <div className="w-full rounded-xl bg-slate-950/95 border border-slate-700 p-3 space-y-2.5">
              {/* Row 1: MITRE ATT&CK Kill-Chain Progression Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-1.5">
                {steps.slice(0, 6).map((step, idx) => {
                  const isSelected = idx === selectedStepIdx;
                  const targetNode = resolveStepTarget(step, idx, routeSpec);
                  const stepMbps = getStepFlowMbps(step, idx);
                  return (
                    <button
                      key={step.id}
                      type="button"
                      onClick={() => {
                        setSelectedStepIdx(idx);
                        setCameraPreset('active_hop');
                      }}
                      className={`px-2 py-1.5 rounded-lg border text-left transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-cyan-950/60 border-cyan-400/70 text-slate-100'
                          : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between text-[10px] font-mono">
                        <span className="text-cyan-300 font-bold">{step.techniqueId}</span>
                        {step.verdict === 'BLOCKED' && <ShieldCheck className="w-3 h-3 text-emerald-400" />}
                        {step.verdict === 'DETECTED' && <AlertTriangle className="w-3 h-3 text-amber-400" />}
                        {step.verdict === 'BYPASSED' && <XCircle className="w-3 h-3 text-red-400" />}
                      </div>
                      <div className="text-[10px] text-slate-300 truncate mt-0.5">{step.tactic}</div>
                      <div className="text-[9px] font-mono text-slate-500 truncate tabular-nums">
                        → {targetNode.name.split(' ')[0]} · {stepMbps}M
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Row 2: Camera Presets + WebGL Traffic Flow Speed & Stream Density + Orbit Controls */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-800 text-[11px] font-mono">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Compass className="w-3.5 h-3.5 text-cyan-400" />
                  {(
                    [
                      { id: 'europe', label: 'EU Sovereign' },
                      { id: 'global', label: 'Global Theater' },
                      { id: 'active_hop', label: 'Track Hop' },
                    ] as const
                  ).map((cam) => (
                    <button
                      key={cam.id}
                      type="button"
                      onClick={() => setCameraPreset(cam.id)}
                      className={`px-2 py-1 rounded border transition-colors cursor-pointer ${
                        cameraPreset === cam.id
                          ? 'bg-slate-800 border-cyan-500/60 text-cyan-200 font-semibold'
                          : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {cam.label}
                    </button>
                  ))}
                </div>

                {/* WebGL Traffic Flow Speed Multiplier & Density */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-slate-500 flex items-center gap-1">
                    <Gauge className="w-3 h-3 text-cyan-400" />
                    Flow:
                  </span>
                  {[0.5, 1, 2, 3].map((spd) => (
                    <button
                      key={spd}
                      type="button"
                      onClick={() => setFlowSpeedMultiplier(spd)}
                      className={`px-1.5 py-0.5 rounded border tabular-nums cursor-pointer ${
                        flowSpeedMultiplier === spd
                          ? 'bg-cyan-500/20 border-cyan-400/60 text-cyan-200 font-semibold'
                          : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {spd}x
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() =>
                      setFlowDensityMode((m) => (m === 'standard' ? 'dense' : 'standard'))
                    }
                    className={`px-2 py-0.5 rounded border flex items-center gap-1 cursor-pointer ${
                      flowDensityMode === 'dense'
                        ? 'bg-amber-500/15 border-amber-500/50 text-amber-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <Waves className="w-3 h-3" />
                    {flowDensityMode === 'dense' ? 'Dense Stream' : 'Standard Pulse'}
                  </button>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setAutoRotateEnabled((v) => !v)}
                    className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 flex items-center gap-1 cursor-pointer"
                  >
                    {autoRotateEnabled ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                    {autoRotateEnabled ? 'Pause' : 'Orbit'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCameraPreset('europe');
                      setInspectedNode(null);
                    }}
                    className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 flex items-center gap-1 cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" />
                    Reset
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
