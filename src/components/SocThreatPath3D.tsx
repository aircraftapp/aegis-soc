import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import {
  Box,
  Play,
  Pause,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ChevronDown,
  ChevronUp,
  Compass,
  Crosshair,
  Zap,
  AlertTriangle,
} from 'lucide-react';

interface SocThreatPath3DProps {
  onExecuteSoarRemediation: () => void;
  onNavigateTab: (tab: any) => void;
  isSoarExecuting: boolean;
}

type NodeSecurityState = 'HARDENED' | 'PROBED' | 'COMPROMISED' | 'TRIGGER_CONTAINED';

interface SovereignNodeSpec {
  id: string;
  label: string;
  tier: string;
  zone: string;
  ip: string;
  x: number;
  z: number;
  height: number;
  kind: 'ingress' | 'perimeter' | 'ztna' | 'sdn' | 'workload' | 'vault' | 'ot_diode';
  detail: string;
}

interface AttackChainStage {
  step: number;
  techniqueId: string;
  tactic: string;
  title: string;
  fromNodeId: string;
  toNodeId: string;
  compromisedNodes: string[];
  probedNodes: string[];
  triggeredDefenseNodes: Array<{
    nodeId: string;
    triggerName: string;
    controlLayer: string;
    actionTaken: string;
    latencyMs: number;
  }>;
  summary: string;
}

interface ThreatPathScenario {
  id: string;
  codeName: string;
  title: string;
  redTeamProfile: string;
  stages: AttackChainStage[];
}

const SOVEREIGN_NETWORK_NODES: SovereignNodeSpec[] = [
  {
    id: 'ext-ingress',
    label: 'External Threat Ingress',
    tier: 'UNTRUSTED EDGE',
    zone: 'Internet Peering AS-EXT',
    ip: '198.51.100.44',
    x: -5.4,
    z: 1.6,
    height: 0.72,
    kind: 'ingress',
    detail: 'Emulated Red Team campaign origination point probing public sovereign edge endpoints.',
  },
  {
    id: 'fw-openbsd-edge',
    label: 'OpenBSD PF + eBPF Edge',
    tier: 'PERIMETER DMZ',
    zone: 'Frankfurt Tier-0 Ingress',
    ip: '10.240.0.1',
    x: -3.2,
    z: 0.4,
    height: 1.05,
    kind: 'perimeter',
    detail: 'Stateful OpenBSD PF + Linux XDP/eBPF wire-speed packet filter and JA4+ TLS inspector.',
  },
  {
    id: 'ztna-broker',
    label: 'ZTNA / OIDC Quorum',
    tier: 'IDENTITY PLANE',
    zone: 'Paris SecNumCloud Core',
    ip: '10.240.8.12',
    x: -1.1,
    z: -1.5,
    height: 1.12,
    kind: 'ztna',
    detail: 'TPM 2.0 Proof-of-Possession identity broker enforcing short-lived mTLS SPIFFE tokens.',
  },
  {
    id: 'nsxt-leaf',
    label: 'NSX-T DFW / ATP Fabric',
    tier: 'SDDC MICRO-SEG',
    zone: 'East-West Distributed Switch',
    ip: '10.240.14.2',
    x: -0.6,
    z: 1.4,
    height: 0.96,
    kind: 'sdn',
    detail: 'NSX-T Distributed Firewall & Advanced Threat Prevention east-west inspection leaf.',
  },
  {
    id: 'k8s-workload',
    label: 'K8s eBPF LSM Cluster',
    tier: 'APP WORKLOAD',
    zone: 'Stockholm Sovereign Leaf',
    ip: '10.240.22.19',
    x: 1.8,
    z: -0.3,
    height: 1.25,
    kind: 'workload',
    detail: 'Hardened Kubernetes worker pool instrumented with eBPF LSM kernel tracepoints & EDR.',
  },
  {
    id: 'pg-vault',
    label: 'PostgreSQL 16 WORM Vault',
    tier: 'CORE DATA VAULT',
    zone: 'Luxembourg DORA Archive',
    ip: '10.240.40.10',
    x: 4.5,
    z: -1.3,
    height: 1.38,
    kind: 'vault',
    detail: 'SLH-DSA signed forensic ledger & encrypted sovereign relational asset database.',
  },
  {
    id: 'ot-diode',
    label: 'Purdue L2 Optical Diode',
    tier: 'OT / ICS ENCLAVE',
    zone: 'Lyon SCADA Isolation Gate',
    ip: '10.99.20.1',
    x: 4.3,
    z: 1.9,
    height: 1.02,
    kind: 'ot_diode',
    detail: 'Unidirectional hardware optical data diode protecting Modbus/OPC-UA industrial substations.',
  },
];

const THREAT_PATH_SCENARIOS: ThreatPathScenario[] = [
  {
    id: 'apt29-identity-chain',
    codeName: 'OP-MIDNIGHT-SOVEREIGN',
    title: 'Identity Token Pivot & East-West Vault Escalation',
    redTeamProfile: 'APT29 / Midnight Blizzard Emulation',
    stages: [
      {
        step: 1,
        techniqueId: 'T1190',
        tactic: 'Initial Access',
        title: 'Perimeter OIDC Gateway Spray',
        fromNodeId: 'ext-ingress',
        toNodeId: 'fw-openbsd-edge',
        compromisedNodes: ['ext-ingress'],
        probedNodes: ['fw-openbsd-edge'],
        triggeredDefenseNodes: [
          {
            nodeId: 'fw-openbsd-edge',
            triggerName: 'OpenBSD PF <bruteforce> Rate Limit',
            controlLayer: 'Perimeter PF/eBPF',
            actionTaken: 'Throttled ingress burst & logged JA4+ fingerprint drift',
            latencyMs: 14,
          },
        ],
        summary: 'Red team probes the Frankfurt OpenBSD PF perimeter gateway; eBPF/XDP rate-limiter fires immediately.',
      },
      {
        step: 2,
        techniqueId: 'T1528',
        tactic: 'Credential Access',
        title: 'Ephemeral OIDC Token Replay',
        fromNodeId: 'fw-openbsd-edge',
        toNodeId: 'ztna-broker',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge'],
        probedNodes: ['ztna-broker'],
        triggeredDefenseNodes: [
          {
            nodeId: 'ztna-broker',
            triggerName: 'ZTNA TPM2 PoP Binding Alert',
            controlLayer: 'ZTNA / IAM',
            actionTaken: 'Flagged mismatched client certificate & revoked token family',
            latencyMs: 28,
          },
        ],
        summary: 'Emulated token hijack reaches Paris ZTNA broker; Proof-of-Possession verification raises high-priority IAM alert.',
      },
      {
        step: 3,
        techniqueId: 'T1059.004',
        tactic: 'Execution',
        title: 'In-Memory Runtime Telemetry Execution',
        fromNodeId: 'ztna-broker',
        toNodeId: 'k8s-workload',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge', 'ztna-broker', 'k8s-workload'],
        probedNodes: ['nsxt-leaf'],
        triggeredDefenseNodes: [
          {
            nodeId: 'k8s-workload',
            triggerName: 'EDR Kernel LSM Fileless Guard',
            controlLayer: 'EDR Kernel LSM',
            actionTaken: 'Isolated pod namespace & streamed syscall trace to PostgreSQL',
            latencyMs: 19,
          },
        ],
        summary: 'Red team establishes simulated foothold in K8s workload cluster; eBPF LSM kernel trigger quarantines container.',
      },
      {
        step: 4,
        techniqueId: 'T1021.004',
        tactic: 'Lateral Movement',
        title: 'East-West SSH Pivot Toward Vault',
        fromNodeId: 'k8s-workload',
        toNodeId: 'nsxt-leaf',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge', 'ztna-broker', 'k8s-workload'],
        probedNodes: ['nsxt-leaf', 'pg-vault'],
        triggeredDefenseNodes: [
          {
            nodeId: 'nsxt-leaf',
            triggerName: 'NSX-T DFW Micro-Seg Deny Rule #408',
            controlLayer: 'NSX-T DFW/ATP',
            actionTaken: 'Dropped unauthorized east-west SSH pivot & pushed SOAR tag',
            latencyMs: 9,
          },
          {
            nodeId: 'k8s-workload',
            triggerName: 'EDR Kernel LSM Containment',
            controlLayer: 'EDR Kernel LSM',
            actionTaken: 'Active pod isolation maintained',
            latencyMs: 19,
          },
        ],
        summary: 'Lateral pivot across SDDC fabric hits NSX-T Distributed Firewall micro-segmentation choke point and is blocked.',
      },
      {
        step: 5,
        techniqueId: 'T1567.002',
        tactic: 'Exfiltration',
        title: 'Core Vault Access & SOAR Quarantine',
        fromNodeId: 'nsxt-leaf',
        toNodeId: 'pg-vault',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge', 'ztna-broker', 'k8s-workload'],
        probedNodes: [],
        triggeredDefenseNodes: [
          {
            nodeId: 'nsxt-leaf',
            triggerName: 'NSX-T DFW Zero-Trust Quarantine',
            controlLayer: 'NSX-T DFW/ATP',
            actionTaken: 'Severed east-west VXLAN segment',
            latencyMs: 8,
          },
          {
            nodeId: 'pg-vault',
            triggerName: 'WORM Ledger Policy Lock + SOAR PB-01',
            controlLayer: 'Core Vault + SOAR',
            actionTaken: 'Vault zero-trust barrier locked; forensic custody hash sealed',
            latencyMs: 12,
          },
        ],
        summary: 'Core PostgreSQL 16 WORM Vault defensive dome engages; synchronized SOAR containment halts the entire kill-chain.',
      },
    ],
  },
  {
    id: 'volt-ot-diode-chain',
    codeName: 'OP-PURDUE-DIODE-BREACH',
    title: 'Edge Appliance Pivot Toward Purdue L2 OT/SCADA',
    redTeamProfile: 'Volt Typhoon OT/ICS Pre-Positioning',
    stages: [
      {
        step: 1,
        techniqueId: 'T1133',
        tactic: 'Initial Access',
        title: 'Edge VPN Session Anomaly',
        fromNodeId: 'ext-ingress',
        toNodeId: 'fw-openbsd-edge',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge'],
        probedNodes: ['nsxt-leaf'],
        triggeredDefenseNodes: [
          {
            nodeId: 'fw-openbsd-edge',
            triggerName: 'WireGuard PQC Enclave Verification',
            controlLayer: 'Perimeter PF/eBPF',
            actionTaken: 'Flagged anomalous session handshake & alerted SOC',
            latencyMs: 16,
          },
        ],
        summary: 'Emulated edge appliance hijack enters perimeter; PQC enclave telemetry flags anomalous session metadata.',
      },
      {
        step: 2,
        techniqueId: 'T1046',
        tactic: 'Discovery',
        title: 'East-West Modbus / OPC-UA Sweep',
        fromNodeId: 'fw-openbsd-edge',
        toNodeId: 'nsxt-leaf',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge', 'nsxt-leaf'],
        probedNodes: ['ot-diode'],
        triggeredDefenseNodes: [
          {
            nodeId: 'nsxt-leaf',
            triggerName: 'NSX Advanced ATP ICS IDS Signature',
            controlLayer: 'NSX-T DFW/ATP',
            actionTaken: 'Detected unauthorized port 502/4840 OT discovery sweep',
            latencyMs: 11,
          },
        ],
        summary: 'Red team runs simulated service discovery across SDDC fabric; NSX ATP ICS IDS triggers immediate alert.',
      },
      {
        step: 3,
        techniqueId: 'T1090.001',
        tactic: 'Lateral Movement',
        title: 'Optical Data Diode Boundary Enforcement',
        fromNodeId: 'nsxt-leaf',
        toNodeId: 'ot-diode',
        compromisedNodes: ['ext-ingress', 'fw-openbsd-edge', 'nsxt-leaf'],
        probedNodes: [],
        triggeredDefenseNodes: [
          {
            nodeId: 'ot-diode',
            triggerName: 'Hardware 1-Way Optical Diode Barrier',
            controlLayer: 'OT/ICS Isolation',
            actionTaken: 'Physically dropped bidirectional IT->OT pivot attempt',
            latencyMs: 2,
          },
          {
            nodeId: 'nsxt-leaf',
            triggerName: 'SOAR Autonomous Segment Lock',
            controlLayer: 'NSX-T DFW/ATP',
            actionTaken: 'Quarantined offending transit VLAN',
            latencyMs: 9,
          },
        ],
        summary: 'Attempted lateral tunnel into Lyon Purdue L2 SCADA hits physical optical diode barrier and is neutralized in 2ms.',
      },
    ],
  },
];

// Reusable scratch objects outside animation loop (zero GC churn)
const _scratchPos = new THREE.Vector3();
const _scratchLook = new THREE.Vector3(0, 0.25, 0);

function createFlowTubeMaterial(colorHex: number, speed: number, opacity: number): THREE.ShaderMaterial {
  const baseColor = new THREE.Color(colorHex);
  const brightHead = baseColor.clone().lerp(new THREE.Color(0xffffff), 0.7);
  return new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uSpeed: { value: speed },
      uOpacity: { value: opacity },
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
      uniform float uOpacity;
      uniform vec3 uColor;
      uniform vec3 uHeadColor;
      varying vec2 vUv;

      void main() {
        float phase = fract(vUv.x * 2.4 - uTime * uSpeed);
        float trail = smoothstep(0.25, 0.92, phase) * (1.0 - smoothstep(0.92, 1.0, phase));
        float head = smoothstep(0.84, 0.94, phase) * (1.0 - smoothstep(0.94, 1.0, phase));
        vec3 col = mix(uColor, uHeadColor, head);
        float alpha = uOpacity * 0.35 + trail * 0.65 + head * 0.35;
        gl_FragColor = vec4(col * (1.0 + head * 0.7), clamp(alpha, 0.0, 0.96));
      }
    `,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
}

// Composite 4-to-7 part procedural 3D sovereign network node grounded bottom-center at y=0
function buildSovereignNodeModel(
  spec: SovereignNodeSpec,
  state: NodeSecurityState,
  hasDefenseTrigger: boolean
): THREE.Group {
  const group = new THREE.Group();
  group.position.set(spec.x, 0, spec.z);

  const stateColor =
    state === 'COMPROMISED'
      ? 0xef4444
      : state === 'PROBED'
      ? 0xf59e0b
      : state === 'TRIGGER_CONTAINED'
      ? 0x10b981
      : 0x22d3ee;

  const chassisColor =
    state === 'COMPROMISED'
      ? 0x3b131b
      : state === 'TRIGGER_CONTAINED'
      ? 0x0f2d27
      : 0x17253b;

  // 1. Soft radial contact shadow disc (grounded flush at y=0.006)
  const shadowGeo = new THREE.CircleGeometry(0.66, 28);
  const shadowMat = new THREE.MeshBasicMaterial({
    color: 0x020617,
    transparent: true,
    opacity: 0.55,
    depthWrite: false,
  });
  const shadowDisc = new THREE.Mesh(shadowGeo, shadowMat);
  shadowDisc.rotation.x = -Math.PI / 2;
  shadowDisc.position.y = 0.006;
  group.add(shadowDisc);

  // 2. Primary metallic plinth base
  const plinthGeo = new THREE.CylinderGeometry(0.46, 0.54, 0.14, spec.kind === 'vault' ? 8 : 6);
  const plinthMat = new THREE.MeshStandardMaterial({
    color: 0x1e293b,
    metalness: 0.82,
    roughness: 0.24,
  });
  const plinth = new THREE.Mesh(plinthGeo, plinthMat);
  plinth.position.y = 0.07;
  group.add(plinth);

  // 3. Secondary silhouette: tiered hardware chassis (varies by node role)
  const chassisGeo =
    spec.kind === 'vault'
      ? new THREE.CylinderGeometry(0.32, 0.36, spec.height, 8)
      : spec.kind === 'ingress'
      ? new THREE.ConeGeometry(0.34, spec.height, 6)
      : new THREE.BoxGeometry(0.56, spec.height, 0.56);
  const chassisMat = new THREE.MeshStandardMaterial({
    color: chassisColor,
    metalness: 0.45,
    roughness: 0.55,
  });
  const chassis = new THREE.Mesh(chassisGeo, chassisMat);
  chassis.position.y = 0.14 + spec.height * 0.5;
  group.add(chassis);

  // 4. Accent detail: glowing core status collar / rack LEDs
  const collarGeo = new THREE.TorusGeometry(0.36, 0.026, 10, 28);
  const collarMat = new THREE.MeshStandardMaterial({
    color: stateColor,
    emissive: stateColor,
    emissiveIntensity: state === 'COMPROMISED' || hasDefenseTrigger ? 1.1 : 0.65,
    metalness: 0.3,
    roughness: 0.28,
  });
  const collar = new THREE.Mesh(collarGeo, collarMat);
  collar.rotation.x = Math.PI / 2;
  collar.position.y = 0.16 + spec.height * 0.68;
  group.add(collar);

  // 5. Top telemetry cap beacon
  const capGeo = new THREE.OctahedronGeometry(0.11, 0);
  const capMat = new THREE.MeshStandardMaterial({
    color: stateColor,
    emissive: stateColor,
    emissiveIntensity: 0.95,
    metalness: 0.2,
    roughness: 0.25,
  });
  const cap = new THREE.Mesh(capGeo, capMat);
  cap.position.y = 0.26 + spec.height;
  group.add(cap);

  // 6. Compromised red alert ring OR Activated Defensive Trigger containment dome
  if (state === 'COMPROMISED') {
    const breachRingGeo = new THREE.TorusGeometry(0.62, 0.02, 8, 32);
    const breachRingMat = new THREE.MeshStandardMaterial({
      color: 0xef4444,
      emissive: 0xef4444,
      emissiveIntensity: 1.15,
      roughness: 0.3,
      metalness: 0.2,
    });
    const breachRing = new THREE.Mesh(breachRingGeo, breachRingMat);
    breachRing.rotation.x = Math.PI / 2;
    breachRing.position.y = 0.16;
    group.add(breachRing);
  }

  if (hasDefenseTrigger) {
    // Hexagonal containment shield dome indicating activated defensive trigger
    const shieldGeo = new THREE.IcosahedronGeometry(0.74, 1);
    const shieldWireMat = new THREE.MeshBasicMaterial({
      color: 0x34d399,
      wireframe: true,
      transparent: true,
      opacity: 0.42,
      depthWrite: false,
    });
    const shieldWire = new THREE.Mesh(shieldGeo, shieldWireMat);
    shieldWire.position.y = 0.14 + spec.height * 0.48;
    group.add(shieldWire);

    const shieldShellMat = new THREE.MeshBasicMaterial({
      color: 0x10b981,
      transparent: true,
      opacity: 0.12,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    const shieldShell = new THREE.Mesh(shieldGeo, shieldShellMat);
    shieldShell.position.y = 0.14 + spec.height * 0.48;
    group.add(shieldShell);
  }

  // 7. Invisible simplified click hitbox on raycaster layer 1
  const hitGeo = new THREE.CylinderGeometry(0.62, 0.62, spec.height + 0.55, 10);
  const hitMat = new THREE.MeshBasicMaterial({ visible: false });
  const hitMesh = new THREE.Mesh(hitGeo, hitMat);
  hitMesh.position.y = (spec.height + 0.55) * 0.5;
  hitMesh.layers.set(1);
  hitMesh.userData = { nodeSpec: spec };
  group.add(hitMesh);

  return group;
}

export const SocThreatPath3D: React.FC<SocThreatPath3DProps> = ({
  onExecuteSoarRemediation,
  onNavigateTab,
  isSoarExecuting,
}) => {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [scenarioId, setScenarioId] = useState<string>(THREAT_PATH_SCENARIOS[0].id);
  const [stageIdx, setStageIdx] = useState<number>(4);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [dockExpanded, setDockExpanded] = useState<boolean>(true);
  const [cameraPreset, setCameraPreset] = useState<'overview' | 'compromised' | 'barriers'>('overview');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('nsxt-leaf');

  const scenario = useMemo(
    () => THREAT_PATH_SCENARIOS.find((s) => s.id === scenarioId) || THREAT_PATH_SCENARIOS[0],
    [scenarioId]
  );

  // Clamp stage index when changing scenarios
  useEffect(() => {
    setStageIdx(scenario.stages.length - 1);
    setIsPlaying(false);
  }, [scenario]);

  // Auto-advance playback across attack chain stages
  useEffect(() => {
    if (!isPlaying) return;
    const timer = window.setInterval(() => {
      setStageIdx((prev) => {
        if (prev + 1 >= scenario.stages.length) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 1800);
    return () => window.clearInterval(timer);
  }, [isPlaying, scenario.stages.length]);

  const currentStage = scenario.stages[Math.min(stageIdx, scenario.stages.length - 1)];

  const dynamicStateRef = useRef({
    scenario,
    stageIdx,
    cameraPreset,
  });
  dynamicStateRef.current = { scenario, stageIdx, cameraPreset };

  const rebuildSceneRef = useRef<(() => void) | null>(null);
  const cameraCommandRef = useRef<((preset: 'overview' | 'compromised' | 'barriers') => void) | null>(null);

  useEffect(() => {
    rebuildSceneRef.current?.();
  }, [scenario, stageIdx]);

  useEffect(() => {
    cameraCommandRef.current?.(cameraPreset);
  }, [cameraPreset]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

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
    const height = Math.max(380, container.clientHeight || 440);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x060b16);
    scene.fog = new THREE.FogExp2(0x060b16, 0.042);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.set(0.2, 6.2, 9.6);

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

    // Studio environment reflections (RoomEnvironment)
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTex = pmremGenerator.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;
    pmremGenerator.dispose();

    // Warm/cool 3-point lighting rig
    const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x0f172a, 0.95);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff1dc, 1.5);
    keyLight.position.set(7, 10, 6);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x22d3ee, 0.85);
    rimLight.position.set(-7, 5, -6);
    scene.add(rimLight);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.minDistance = 4.5;
    controls.maxDistance = 16.5;
    controls.maxPolarAngle = Math.PI * 0.46;

    // Ground sovereign enclave floor plane + subtle architectural grid
    const floorGeo = new THREE.PlaneGeometry(34, 24);
    const floorMat = new THREE.MeshStandardMaterial({
      color: 0x081020,
      roughness: 0.82,
      metalness: 0.25,
    });
    const floorMesh = new THREE.Mesh(floorGeo, floorMat);
    floorMesh.rotation.x = -Math.PI / 2;
    floorMesh.position.y = -0.01;
    scene.add(floorMesh);

    const gridHelper = new THREE.GridHelper(22, 22, 0x1e3a5f, 0x0f1f36);
    gridHelper.position.y = 0.002;
    scene.add(gridHelper);

    const dynamicGroup = new THREE.Group();
    scene.add(dynamicGroup);

    interface ActiveFlowEntry {
      material: THREE.ShaderMaterial;
      curve: THREE.CatmullRomCurve3;
      orb: THREE.Mesh;
      speed: number;
      phase: number;
    }

    let flowEntries: ActiveFlowEntry[] = [];
    let raycastTargets: THREE.Object3D[] = [];

    const clearDynamicGroup = () => {
      while (dynamicGroup.children.length > 0) {
        const child = dynamicGroup.children[0];
        dynamicGroup.remove(child);
        child.traverse((obj) => {
          const r = obj as THREE.Mesh | THREE.Line;
          if ((obj as THREE.Mesh).isMesh || (obj as THREE.Line).isLine) {
            r.geometry?.dispose();
            if (Array.isArray(r.material)) {
              r.material.forEach((m) => m.dispose());
            } else {
              r.material?.dispose();
            }
          }
        });
      }
      flowEntries = [];
      raycastTargets = [];
    };

    const rebuildScene = () => {
      clearDynamicGroup();
      const { scenario: curScenario, stageIdx: curIdx } = dynamicStateRef.current;
      const activeStage = curScenario.stages[Math.min(curIdx, curScenario.stages.length - 1)];
      if (!activeStage) return;

      const compromisedSet = new Set(activeStage.compromisedNodes);
      const probedSet = new Set(activeStage.probedNodes);
      const triggerMap = new Map(
        activeStage.triggeredDefenseNodes.map((t) => [t.nodeId, t])
      );

      // 1. Place composite sovereign network nodes
      const nodeById = new Map<string, SovereignNodeSpec>();
      SOVEREIGN_NETWORK_NODES.forEach((spec) => {
        nodeById.set(spec.id, spec);
        const hasTrigger = triggerMap.has(spec.id);
        let state: NodeSecurityState = 'HARDENED';
        if (compromisedSet.has(spec.id)) {
          state = 'COMPROMISED';
        } else if (hasTrigger) {
          state = 'TRIGGER_CONTAINED';
        } else if (probedSet.has(spec.id)) {
          state = 'PROBED';
        }
        const model = buildSovereignNodeModel(spec, state, hasTrigger);
        dynamicGroup.add(model);
        model.traverse((obj) => {
          if (obj.userData?.nodeSpec) {
            raycastTargets.push(obj);
          }
        });
      });

      // 2. Render WebGL animated attack-progression paths up to current stage
      curScenario.stages.forEach((st, idx) => {
        const fromNode = nodeById.get(st.fromNodeId);
        const toNode = nodeById.get(st.toNodeId);
        if (!fromNode || !toNode) return;

        const isReached = idx <= curIdx;
        const isCurrent = idx === curIdx;
        const startPt = new THREE.Vector3(fromNode.x, 0.55, fromNode.z);
        const endPt = new THREE.Vector3(toNode.x, 0.55, toNode.z);
        const midPt = startPt.clone().lerp(endPt, 0.5);
        midPt.y += isCurrent ? 1.35 : 0.95;

        const curve = new THREE.CatmullRomCurve3([startPt, midPt, endPt]);

        if (!isReached) {
          // Subtle projected path outline for upcoming unreached stages
          const previewPts = curve.getPoints(32);
          const previewGeo = new THREE.BufferGeometry().setFromPoints(previewPts);
          const previewMat = new THREE.LineBasicMaterial({
            color: 0x334155,
            transparent: true,
            opacity: 0.45,
          });
          dynamicGroup.add(new THREE.Line(previewGeo, previewMat));
          return;
        }

        const isDefendedHop = st.triggeredDefenseNodes.some((t) => t.nodeId === st.toNodeId);
        const pathColor = isDefendedHop ? 0x10b981 : isCurrent ? 0xef4444 : 0xf59e0b;

        const tubeGeo = new THREE.TubeGeometry(curve, 44, isCurrent ? 0.06 : 0.038, 8, false);
        const tubeMat = createFlowTubeMaterial(
          pathColor,
          isCurrent ? 0.95 : 0.55,
          isCurrent ? 0.95 : 0.72
        );
        dynamicGroup.add(new THREE.Mesh(tubeGeo, tubeMat));

        const orb = new THREE.Mesh(
          new THREE.SphereGeometry(isCurrent ? 0.11 : 0.075, 12, 12),
          new THREE.MeshBasicMaterial({ color: pathColor })
        );
        dynamicGroup.add(orb);

        flowEntries.push({
          material: tubeMat,
          curve,
          orb,
          speed: isCurrent ? 0.58 : 0.34,
          phase: (idx * 0.23) % 1,
        });
      });
    };

    rebuildSceneRef.current = rebuildScene;
    rebuildScene();

    // Smooth camera preset transitions (cancelled when user drags OrbitControls)
    let cameraGoal: THREE.Vector3 | null = null;
    controls.addEventListener('start', () => {
      cameraGoal = null;
    });

    cameraCommandRef.current = (preset) => {
      if (preset === 'overview') {
        cameraGoal = new THREE.Vector3(0.2, 6.2, 9.6);
      } else if (preset === 'compromised') {
        cameraGoal = new THREE.Vector3(-3.2, 4.4, 6.2);
      } else if (preset === 'barriers') {
        cameraGoal = new THREE.Vector3(3.4, 4.5, 6.4);
      }
    };

    // Layer-1 raycasting on click
    const raycaster = new THREE.Raycaster();
    raycaster.layers.set(1);
    const pointerNdc = new THREE.Vector2();

    const handleClick = (ev: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointerNdc.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointerNdc.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointerNdc, camera);
      const hits = raycaster.intersectObjects(raycastTargets, false);
      if (hits.length > 0 && hits[0].object.userData?.nodeSpec) {
        const spec = hits[0].object.userData.nodeSpec as SovereignNodeSpec;
        setSelectedNodeId(spec.id);
      }
    };
    renderer.domElement.addEventListener('click', handleClick);

    const resizeObserver = new ResizeObserver(() => {
      const w = Math.max(320, container.clientWidth);
      const h = Math.max(380, container.clientHeight || 440);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });
    resizeObserver.observe(container);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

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

      if (cameraGoal) {
        camera.position.x = THREE.MathUtils.damp(camera.position.x, cameraGoal.x, 4.5, dt);
        camera.position.y = THREE.MathUtils.damp(camera.position.y, cameraGoal.y, 4.5, dt);
        camera.position.z = THREE.MathUtils.damp(camera.position.z, cameraGoal.z, 4.5, dt);
        if (camera.position.distanceTo(cameraGoal) < 0.04) {
          cameraGoal = null;
        }
      }

      const tShader = prefersReducedMotion ? 0.35 : elapsed;
      for (let i = 0; i < flowEntries.length; i++) {
        const entry = flowEntries[i];
        entry.material.uniforms.uTime.value = tShader;
        const p = prefersReducedMotion ? 0.65 : (elapsed * entry.speed + entry.phase) % 1;
        entry.curve.getPointAt(p, _scratchPos);
        entry.orb.position.copy(_scratchPos);
      }

      controls.target.copy(_scratchLook);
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
      renderer.domElement.removeEventListener('click', handleClick);
      clearDynamicGroup();
      floorGeo.dispose();
      floorMat.dispose();
      gridHelper.geometry.dispose();
      if (Array.isArray(gridHelper.material)) {
        gridHelper.material.forEach((m) => m.dispose());
      } else {
        gridHelper.material.dispose();
      }
      envTex.dispose();
      controls.dispose();
      renderer.dispose();
    };
  }, []);

  const inspectedNodeSpec = useMemo(
    () => SOVEREIGN_NETWORK_NODES.find((n) => n.id === selectedNodeId) || null,
    [selectedNodeId]
  );

  const inspectedTrigger = useMemo(
    () =>
      currentStage?.triggeredDefenseNodes.find((t) => t.nodeId === selectedNodeId) || null,
    [currentStage, selectedNodeId]
  );

  const inspectedCompromised = useMemo(
    () => Boolean(selectedNodeId && currentStage?.compromisedNodes.includes(selectedNodeId)),
    [currentStage, selectedNodeId]
  );

  return (
    <section
      aria-label="Interactive 3D Sovereign Network Threat Path Visualizer"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header Bar outside WebGL Canvas */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Box className="w-3.5 h-3.5" />
              Interactive 3D Threat Path Visualizer (WebGL)
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">{scenario.codeName}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-emerald-400 tabular-nums">
              {currentStage.triggeredDefenseNodes.length} Defensive Triggers Active
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Sovereign Network Attack Progression — Compromised Nodes &amp; Activated Defense Barriers
          </h2>
          <p className="text-xs text-slate-400">
            Step through the emulated red team chain across Perimeter PF/eBPF, ZTNA, NSX-T DFW, Kubernetes LSM, PostgreSQL WORM Vault, and Purdue L2 Optical Diode. Click any 3D node to inspect posture and activated triggers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {THREAT_PATH_SCENARIOS.map((sc) => (
            <button
              key={sc.id}
              type="button"
              onClick={() => setScenarioId(sc.id)}
              className={`px-2.5 py-1.5 rounded-lg text-xs font-mono border transition-colors cursor-pointer ${
                sc.id === scenario.id
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {sc.codeName}
            </button>
          ))}
          <button
            type="button"
            onClick={() => onNavigateTab('red_team')}
            className="px-3 py-1.5 rounded-lg bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-red-300 text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
          >
            <Crosshair className="w-3.5 h-3.5" />
            Red Team Ops Dashboard
          </button>
        </div>
      </div>

      {/* Unobstructed 3D WebGL Viewport */}
      <div className="relative w-full h-[450px] bg-[#060b16]">
        <div ref={mountRef} className="w-full h-full" />

        {/* Minimal Top-Left Phase & Legend Readout (solid rgba, zero backdrop-blur) */}
        <div className="pointer-events-none absolute top-3 left-3 px-3 py-2 rounded-lg bg-slate-950/92 border border-slate-800 text-[11px] font-mono space-y-1 max-w-sm">
          <div className="text-cyan-300 font-semibold">
            Stage 0{currentStage.step}/{scenario.stages.length} · {currentStage.techniqueId} ({currentStage.tactic})
          </div>
          <div className="text-slate-300 font-sans text-xs leading-snug">
            {currentStage.summary}
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[10px] pt-0.5">
            <span className="text-red-400">● Compromised ({currentStage.compromisedNodes.length})</span>
            <span className="text-amber-400">● Probed</span>
            <span className="text-emerald-400">◆ Defense Trigger Shield</span>
            <span className="text-cyan-300">● Hardened</span>
          </div>
        </div>

        {/* Dismissible Clicked Node Telemetry Inspector (top-right, solid surface) */}
        {inspectedNodeSpec && (
          <div className="absolute top-3 right-3 px-3.5 py-2.5 rounded-lg bg-slate-950/95 border border-slate-700 text-xs max-w-xs space-y-1.5">
            <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
              <span className="text-cyan-300 font-semibold">{inspectedNodeSpec.tier}</span>
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="text-slate-400 hover:text-slate-100 text-[10px] cursor-pointer"
              >
                Close
              </button>
            </div>
            <div className="font-semibold text-slate-100 flex items-center justify-between gap-2">
              <span>{inspectedNodeSpec.label}</span>
              <span className="font-mono text-[10px] text-slate-400">{inspectedNodeSpec.ip}</span>
            </div>
            <p className="text-[11px] text-slate-400 leading-snug">{inspectedNodeSpec.detail}</p>

            {inspectedCompromised && (
              <div className="px-2 py-1 rounded bg-red-950/70 border border-red-800/70 text-[11px] font-mono text-red-300 flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                Red Team Emulated Foothold Active
              </div>
            )}

            {inspectedTrigger ? (
              <div className="px-2.5 py-1.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-[11px] space-y-0.5">
                <div className="font-mono text-emerald-300 font-semibold flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  {inspectedTrigger.triggerName} ({inspectedTrigger.latencyMs}ms)
                </div>
                <div className="text-slate-300">{inspectedTrigger.actionTaken}</div>
              </div>
            ) : (
              <div className="text-[10px] font-mono text-slate-500">
                Zone: {inspectedNodeSpec.zone}
              </div>
            )}
          </div>
        )}

        {/* Collapsible Unified Bottom Control Dock */}
        <div className="absolute bottom-3 left-1/2 -translate-x-1/2 w-[min(920px,95%)] flex flex-col items-center">
          <button
            type="button"
            onClick={() => setDockExpanded((v) => !v)}
            className="px-3 py-1 rounded-t-lg bg-slate-950/95 border border-b-0 border-slate-700 text-[11px] font-mono text-slate-300 hover:text-cyan-300 flex items-center gap-1.5 cursor-pointer"
          >
            {dockExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronUp className="w-3 h-3" />}
            {dockExpanded ? 'Hide 3D Threat Path Controls' : 'Show 3D Threat Path Controls'}
          </button>

          {dockExpanded && (
            <div className="w-full rounded-xl bg-slate-950/95 border border-slate-700 p-3 space-y-2.5">
              {/* Row 1: Attack Chain Stage Scrubber */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-1.5">
                {scenario.stages.map((st, idx) => {
                  const isSelected = idx === stageIdx;
                  const isReached = idx <= stageIdx;
                  return (
                    <button
                      key={st.step}
                      type="button"
                      onClick={() => {
                        setIsPlaying(false);
                        setStageIdx(idx);
                        setSelectedNodeId(st.toNodeId);
                      }}
                      className={`px-2 py-1.5 rounded-lg border text-left transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-cyan-950/60 border-cyan-400/70 text-slate-100'
                          : isReached
                          ? 'bg-slate-900 border-emerald-800/60 text-slate-200 hover:border-slate-600'
                          : 'bg-slate-900/60 border-slate-800 text-slate-500 hover:text-slate-300'
                      }`}
                    >
                      <div className="flex items-center justify-between text-[10px] font-mono">
                        <span className="text-cyan-300 font-bold">0{st.step} · {st.techniqueId}</span>
                        <Zap className={`w-3 h-3 ${isReached ? 'text-emerald-400' : 'text-slate-600'}`} />
                      </div>
                      <div className="text-[10px] truncate mt-0.5">{st.title}</div>
                    </button>
                  );
                })}
              </div>

              {/* Row 2: Playback, Camera Presets & SOAR Containment Action */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-800 text-[11px] font-mono">
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      if (!isPlaying && stageIdx >= scenario.stages.length - 1) {
                        setStageIdx(0);
                      }
                      setIsPlaying((v) => !v);
                    }}
                    className="px-2.5 py-1 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold flex items-center gap-1 cursor-pointer"
                  >
                    {isPlaying ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                    {isPlaying ? 'Pause Chain' : 'Replay Attack Chain'}
                  </button>

                  <Compass className="w-3.5 h-3.5 text-cyan-400 ml-1" />
                  {(
                    [
                      { id: 'overview', label: 'Full Network' },
                      { id: 'compromised', label: 'Compromised Ingress' },
                      { id: 'barriers', label: 'Defense Shields' },
                    ] as const
                  ).map((cam) => (
                    <button
                      key={cam.id}
                      type="button"
                      onClick={() => setCameraPreset(cam.id)}
                      className={`px-2 py-1 rounded border cursor-pointer ${
                        cameraPreset === cam.id
                          ? 'bg-slate-800 border-cyan-500/60 text-cyan-200 font-semibold'
                          : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {cam.label}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={onExecuteSoarRemediation}
                    disabled={isSoarExecuting}
                    className="px-2.5 py-1 rounded bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white font-semibold flex items-center gap-1 cursor-pointer"
                  >
                    <ShieldAlert className="w-3 h-3" />
                    {isSoarExecuting ? 'Quarantining...' : 'Activate SOAR Quarantine'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setCameraPreset('overview');
                      setStageIdx(scenario.stages.length - 1);
                      setIsPlaying(false);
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

      {/* Activated Defensive Triggers Strip below viewport */}
      <div className="px-5 py-3 bg-slate-950/70 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-[11px] text-slate-400 uppercase">Active Triggers:</span>
          {currentStage.triggeredDefenseNodes.map((trg) => (
            <button
              key={`${trg.nodeId}-${trg.triggerName}`}
              type="button"
              onClick={() => setSelectedNodeId(trg.nodeId)}
              className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300 font-mono text-[11px] flex items-center gap-1 hover:border-emerald-500/70 cursor-pointer"
            >
              <ShieldCheck className="w-3 h-3" />
              {trg.triggerName} · {trg.latencyMs}ms
            </button>
          ))}
        </div>
        <span className="font-mono text-[11px] text-slate-500">
          Red Team Profile: {scenario.redTeamProfile}
        </span>
      </div>
    </section>
  );
};
