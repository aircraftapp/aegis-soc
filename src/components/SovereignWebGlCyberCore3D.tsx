import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import {
  Camera,
  ChevronDown,
  ChevronUp,
  Flame,
  Layers,
  Pause,
  Play,
  RotateCcw,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';

type CameraPresetId = 'overview' | 'core' | 'top' | 'hero' | 'stealth';
type ThemePresetId = 'cyan' | 'blackops' | 'thermal' | 'titanium';

const CAMERA_PRESETS: Record<
  CameraPresetId,
  { pos: [number, number, number]; target: [number, number, number] }
> = {
  overview: { pos: [7.8, 5.4, 8.6], target: [0, 0.9, 0] },
  core: { pos: [3.4, 2.5, 4.1], target: [0, 1.35, 0] },
  top: { pos: [0.01, 11.8, 0.8], target: [0, 0.6, 0] },
  hero: { pos: [-6.4, 2.1, 7.6], target: [0, 1.2, 0] },
  stealth: { pos: [5.4, 1.75, -6.2], target: [0, 1.25, 0] },
};

const THEME_PALETTES: Record<
  ThemePresetId,
  { primary: number; secondary: number; accent: number; hostile: number; label: string }
> = {
  cyan: {
    primary: 0x22d3ee,
    secondary: 0x34d399,
    accent: 0xa78bfa,
    hostile: 0xfb7185,
    label: 'Sovereign Cyan',
  },
  blackops: {
    primary: 0x10b981,
    secondary: 0xf59e0b,
    accent: 0xa855f7,
    hostile: 0xf43f5e,
    label: 'BlackOps Stealth',
  },
  thermal: {
    primary: 0xf59e0b,
    secondary: 0xfb7185,
    accent: 0x38bdf8,
    hostile: 0xef4444,
    label: 'Thermal Ops',
  },
  titanium: {
    primary: 0xe2e8f0,
    secondary: 0x60a5fa,
    accent: 0xfbbf24,
    hostile: 0xf43f5e,
    label: 'Titanium Gold',
  },
};

// Module-scope reusable math objects (zero GC inside animation loop)
const _vec3 = new THREE.Vector3();
const _targetPos = new THREE.Vector3();
const _targetLook = new THREE.Vector3();
const _dummy = new THREE.Object3D();
const _color = new THREE.Color();

function createProceduralGridTexture(): THREE.CanvasTexture {
  const size = 512;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const ctx = c.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#030816';
    ctx.fillRect(0, 0, size, size);

    ctx.strokeStyle = 'rgba(34, 211, 238, 0.14)';
    ctx.lineWidth = 1;
    const step = 32;
    for (let i = 0; i <= size; i += step) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i, size);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, i);
      ctx.lineTo(size, i);
      ctx.stroke();
    }

    ctx.strokeStyle = 'rgba(56, 189, 248, 0.28)';
    ctx.lineWidth = 2;
    ctx.strokeRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(8, 8);
  return tex;
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const size = 256;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const ctx = c.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(
      size / 2,
      size / 2,
      8,
      size / 2,
      size / 2,
      size / 2
    );
    grad.addColorStop(0, 'rgba(0, 0, 0, 0.72)');
    grad.addColorStop(0.55, 'rgba(2, 6, 23, 0.35)');
    grad.addColorStop(1, 'rgba(2, 6, 23, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

export const SovereignWebGlCyberCore3D: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const mountRef = useRef<HTMLDivElement | null>(null);
  const [cameraPreset, setCameraPreset] = useState<CameraPresetId>('overview');
  const [themePreset, setThemePreset] = useState<ThemePresetId>('cyan');
  const [explodedPct, setExplodedPct] = useState<number>(0);
  const [attackSurge, setAttackSurge] = useState<boolean>(false);
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [dockCollapsed, setDockCollapsed] = useState<boolean>(false);
  const [webglError, setWebglError] = useState<string | null>(null);

  // Mutable live refs so React state updates never recreate the WebGL context
  const stateRef = useRef({
    cameraPreset: 'overview' as CameraPresetId,
    cameraTransitionActive: false,
    themePreset: 'cyan' as ThemePresetId,
    explodedTarget: 0,
    attackSurge: false,
    isPlaying: true,
    captureSnapshot: null as (() => void) | null,
  });

  useEffect(() => {
    stateRef.current.explodedTarget = explodedPct / 100;
  }, [explodedPct]);

  useEffect(() => {
    stateRef.current.attackSurge = attackSurge;
  }, [attackSurge]);

  useEffect(() => {
    stateRef.current.isPlaying = isPlaying;
  }, [isPlaying]);

  useEffect(() => {
    stateRef.current.themePreset = themePreset;
  }, [themePreset]);

  const handleSelectCameraPreset = (preset: CameraPresetId) => {
    setCameraPreset(preset);
    stateRef.current.cameraPreset = preset;
    stateRef.current.cameraTransitionActive = true;
  };

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    // Software WebGL detection via renderer string
    const isSoftwareGl = (() => {
      try {
        const probe = document.createElement('canvas').getContext('webgl2');
        if (!probe) return true;
        const ext = probe.getExtension('WEBGL_debug_renderer_info');
        const param = ext ? ext.UNMASKED_RENDERER_WEBGL : probe.RENDERER;
        const gpu = String(probe.getParameter(param));
        probe.getExtension('WEBGL_lose_context')?.loseContext();
        return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
      } catch {
        return true;
      }
    })();

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglError('WebGL2 context unavailable in this browser.');
      return;
    }

    const initWidth = container.clientWidth || 880;
    const initHeight = container.clientHeight || 460;
    renderer.setSize(initWidth, initHeight);
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    container.appendChild(renderer.domElement);

    const onContextLost = (e: Event) => {
      e.preventDefault();
      setWebglError('WebGL2 context interrupted. Reloading graphics surface...');
    };
    const onContextRestored = () => {
      setWebglError(null);
    };
    renderer.domElement.addEventListener('webglcontextlost', onContextLost, false);
    renderer.domElement.addEventListener('webglcontextrestored', onContextRestored, false);

    // Scene + Fog matched to deep obsidian horizon
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x020617);
    scene.fog = new THREE.FogExp2(0x020617, 0.042);

    // Mandatory procedural RoomEnvironment for PBR metallic & crystal reflections
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTarget = pmremGenerator.fromScene(new RoomEnvironment(), 0.04);
    scene.environment = envTarget.texture;
    pmremGenerator.dispose();

    // Camera + Controls
    const camera = new THREE.PerspectiveCamera(44, initWidth / initHeight, 0.1, 100);
    camera.position.set(...CAMERA_PRESETS.overview.pos);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.target.set(...CAMERA_PRESETS.overview.target);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.minDistance = 3.0;
    controls.maxDistance = 18.0;
    controls.maxPolarAngle = Math.PI * 0.485;
    controls.addEventListener('start', () => {
      stateRef.current.cameraTransitionActive = false;
    });

    // Studio 3-Point Warm/Cool Lighting Rig
    const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x0f172a, 0.85);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff1dc, 2.1);
    keyLight.position.set(7.5, 11.5, 6.5);
    keyLight.castShadow = !isSoftwareGl;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.left = -8;
    keyLight.shadow.camera.right = 8;
    keyLight.shadow.camera.top = 8;
    keyLight.shadow.camera.bottom = -8;
    keyLight.shadow.bias = -0.0005;
    keyLight.shadow.normalBias = 0.02;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.35);
    rimLight.position.set(-7.0, 5.0, -7.5);
    scene.add(rimLight);

    // Disposable tracking collections
    const geometries: THREE.BufferGeometry[] = [];
    const materials: THREE.Material[] = [];
    const textures: THREE.Texture[] = [];

    const trackGeo = <T extends THREE.BufferGeometry>(g: T): T => {
      geometries.push(g);
      return g;
    };
    const trackMat = <T extends THREE.Material>(m: T): T => {
      materials.push(m);
      return m;
    };

    // Grounded Tactical Floor Plane + Radial Contact Shadow
    const gridTex = createProceduralGridTexture();
    gridTex.anisotropy = renderer.capabilities.getMaxAnisotropy();
    textures.push(gridTex);

    const floorMat = trackMat(
      new THREE.MeshStandardMaterial({
        map: gridTex,
        roughness: 0.72,
        metalness: 0.25,
        polygonOffset: true,
        polygonOffsetFactor: 1,
        polygonOffsetUnits: 1,
      })
    );
    const floorMesh = new THREE.Mesh(trackGeo(new THREE.CircleGeometry(18, 64)), floorMat);
    floorMesh.rotation.x = -Math.PI / 2;
    floorMesh.position.y = 0;
    floorMesh.receiveShadow = true;
    scene.add(floorMesh);

    const contactTex = createContactShadowTexture();
    textures.push(contactTex);
    const contactMat = trackMat(
      new THREE.MeshBasicMaterial({
        map: contactTex,
        transparent: true,
        opacity: 0.55,
        depthWrite: false,
      })
    );
    const contactPlane = new THREE.Mesh(trackGeo(new THREE.PlaneGeometry(5.6, 5.6)), contactMat);
    contactPlane.rotation.x = -Math.PI / 2;
    contactPlane.position.y = 0.02;
    scene.add(contactPlane);

    // 3D Tactical Perimeter Radar Sweep Ring + Outer Stealth Horizon Ring
    const radarRingMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x10b981,
        emissive: 0x10b981,
        emissiveIntensity: 0.75,
        metalness: 0.7,
        roughness: 0.25,
        transparent: true,
        opacity: 0.62,
      })
    );
    const radarRingMesh = new THREE.Mesh(
      trackGeo(new THREE.RingGeometry(4.48, 4.66, 64)),
      radarRingMat
    );
    radarRingMesh.rotation.x = -Math.PI / 2;
    radarRingMesh.position.y = 0.04;
    scene.add(radarRingMesh);

    const radarBeamMesh = new THREE.Mesh(
      trackGeo(new THREE.RingGeometry(0.4, 4.55, 48, 1, 0, Math.PI / 7)),
      trackMat(
        new THREE.MeshBasicMaterial({
          color: 0x10b981,
          transparent: true,
          opacity: 0.14,
          side: THREE.DoubleSide,
          depthWrite: false,
        })
      )
    );
    radarBeamMesh.rotation.x = -Math.PI / 2;
    radarBeamMesh.position.y = 0.05;
    scene.add(radarBeamMesh);

    // =========================================================================
    // COMPOSITE HERO MODEL 1: Central Sovereign ZeroTrustBSD / PQC Core Reactor
    // (7 distinct procedural parts with varied roughness/metalness, bottom-center pivot)
    // =========================================================================
    const coreGroup = new THREE.Group();
    scene.add(coreGroup);

    const darkTitaniumMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x1e293b,
        metalness: 0.88,
        roughness: 0.28,
      })
    );
    const brushedAlloyMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x64748b,
        metalness: 0.92,
        roughness: 0.18,
      })
    );
    const matteChassisMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x0f172a,
        metalness: 0.25,
        roughness: 0.78,
      })
    );
    const coreEmissiveMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x22d3ee,
        emissive: 0x22d3ee,
        emissiveIntensity: 1.35,
        metalness: 0.4,
        roughness: 0.2,
      })
    );
    const ringSecondaryMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x34d399,
        emissive: 0x34d399,
        emissiveIntensity: 0.55,
        metalness: 0.85,
        roughness: 0.22,
      })
    );
    const crystalDomeMat = trackMat(
      new THREE.MeshPhysicalMaterial({
        color: 0x93c5fd,
        metalness: 0.05,
        roughness: 0.08,
        clearcoat: 1.0,
        ior: 1.6,
        thickness: 1.2,
        transmission: isSoftwareGl ? 0 : 0.88,
        transparent: true,
        opacity: isSoftwareGl ? 0.26 : 1,
        depthWrite: false,
      })
    );

    // Part 1: Grounded Stepped Plinth Base (y = 0..0.38)
    const plinth = new THREE.Mesh(
      trackGeo(new THREE.CylinderGeometry(1.45, 1.75, 0.36, 8)),
      matteChassisMat
    );
    plinth.position.y = 0.18;
    plinth.castShadow = true;
    plinth.receiveShadow = true;
    coreGroup.add(plinth);

    // Part 2: Machined Metallic Collar Ring
    const collar = new THREE.Mesh(
      trackGeo(new THREE.CylinderGeometry(1.18, 1.32, 0.22, 24)),
      darkTitaniumMat
    );
    collar.position.y = 0.47;
    collar.castShadow = true;
    coreGroup.add(collar);

    // Part 3: Inner Octahedral Quantum Core Crystal
    const coreCrystal = new THREE.Mesh(
      trackGeo(new THREE.OctahedronGeometry(0.68, 0)),
      coreEmissiveMat
    );
    coreCrystal.position.y = 1.42;
    coreCrystal.castShadow = true;
    coreGroup.add(coreCrystal);

    // Part 4: Wireframe Cage Around Crystal
    const crystalEdges = new THREE.LineSegments(
      trackGeo(new THREE.EdgesGeometry(new THREE.OctahedronGeometry(0.82, 0))),
      trackMat(new THREE.LineBasicMaterial({ color: 0xe2e8f0, transparent: true, opacity: 0.7 }))
    );
    crystalEdges.position.y = 1.42;
    coreGroup.add(crystalEdges);

    // Part 5 & 6: Dual Counter-Rotating Gyroscopic Defense Rings
    const gyroRingA = new THREE.Mesh(
      trackGeo(new THREE.TorusGeometry(1.16, 0.055, 16, 64)),
      brushedAlloyMat
    );
    gyroRingA.position.y = 1.42;
    gyroRingA.castShadow = true;
    coreGroup.add(gyroRingA);

    const gyroRingB = new THREE.Mesh(
      trackGeo(new THREE.TorusGeometry(1.42, 0.04, 16, 64)),
      ringSecondaryMat
    );
    gyroRingB.position.y = 1.42;
    coreGroup.add(gyroRingB);

    // Part 7: Outer Optical Shield Dome (rendered last with depthWrite: false)
    const shieldDome = new THREE.Mesh(
      trackGeo(new THREE.SphereGeometry(1.62, 32, 24)),
      crystalDomeMat
    );
    shieldDome.position.y = 1.42;
    shieldDome.renderOrder = 4;
    coreGroup.add(shieldDome);

    // =========================================================================
    // COMPOSITE PERIMETER ENCLAVE TOWERS (6 Multi-Part Nodes on Hexagon)
    // =========================================================================
    const nodeRadius = 4.6;
    const nodePositions: THREE.Vector3[] = [];
    const nodeCapMaterials: THREE.MeshStandardMaterial[] = [];

    const towerBaseGeo = trackGeo(new THREE.CylinderGeometry(0.46, 0.56, 0.24, 6));
    const towerBodyGeo = trackGeo(new THREE.CylinderGeometry(0.32, 0.4, 0.96, 6));
    const towerCollarGeo = trackGeo(new THREE.TorusGeometry(0.38, 0.035, 10, 24));
    const towerSpireGeo = trackGeo(new THREE.ConeGeometry(0.14, 0.48, 6));

    for (let i = 0; i < 6; i++) {
      const angle = (i / 6) * Math.PI * 2 + Math.PI / 6;
      const nx = Math.cos(angle) * nodeRadius;
      const nz = Math.sin(angle) * nodeRadius;
      nodePositions.push(new THREE.Vector3(nx, 1.18, nz));

      const towerGroup = new THREE.Group();
      towerGroup.position.set(nx, 0, nz);

      const tBase = new THREE.Mesh(towerBaseGeo, matteChassisMat);
      tBase.position.y = 0.12;
      tBase.castShadow = true;
      tBase.receiveShadow = true;
      towerGroup.add(tBase);

      const tBody = new THREE.Mesh(towerBodyGeo, darkTitaniumMat);
      tBody.position.y = 0.72;
      tBody.castShadow = true;
      towerGroup.add(tBody);

      const capMat = trackMat(
        new THREE.MeshStandardMaterial({
          color: 0x22d3ee,
          emissive: 0x22d3ee,
          emissiveIntensity: 0.9,
          metalness: 0.5,
          roughness: 0.2,
        })
      );
      nodeCapMaterials.push(capMat);

      const tCollar = new THREE.Mesh(towerCollarGeo, capMat);
      tCollar.rotation.x = Math.PI / 2;
      tCollar.position.y = 1.24;
      towerGroup.add(tCollar);

      const tSpire = new THREE.Mesh(towerSpireGeo, brushedAlloyMat);
      tSpire.position.y = 1.48;
      towerGroup.add(tSpire);

      scene.add(towerGroup);
    }

    // =========================================================================
    // CURVED OPTICAL CONDUITS (Core Spokes + Outer MPLS/SRv6 Ring)
    // =========================================================================
    const conduitCurves: THREE.CatmullRomCurve3[] = [];
    const spokeConduitMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x1e3a5f,
        emissive: 0x0ea5e9,
        emissiveIntensity: 0.3,
        metalness: 0.7,
        roughness: 0.3,
        transparent: true,
        opacity: 0.72,
      })
    );
    const ringConduitMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0x1e293b,
        emissive: 0xa78bfa,
        emissiveIntensity: 0.28,
        metalness: 0.75,
        roughness: 0.25,
        transparent: true,
        opacity: 0.65,
      })
    );

    const coreAnchor = new THREE.Vector3(0, 1.42, 0);
    for (let i = 0; i < 6; i++) {
      // Spoke curve (Node -> Core)
      const start = nodePositions[i];
      const mid = start.clone().lerp(coreAnchor, 0.5);
      mid.y += 1.05;
      const spokeCurve = new THREE.CatmullRomCurve3([start, mid, coreAnchor]);
      conduitCurves.push(spokeCurve);
      const spokeTube = new THREE.Mesh(
        trackGeo(new THREE.TubeGeometry(spokeCurve, 32, 0.026, 8, false)),
        spokeConduitMat
      );
      scene.add(spokeTube);

      // Ring curve (Node i -> Node i+1)
      const next = nodePositions[(i + 1) % 6];
      const rMid = start.clone().lerp(next, 0.5);
      rMid.y += 0.55;
      const ringCurve = new THREE.CatmullRomCurve3([start, rMid, next]);
      conduitCurves.push(ringCurve);
      const ringTube = new THREE.Mesh(
        trackGeo(new THREE.TubeGeometry(ringCurve, 28, 0.02, 8, false)),
        ringConduitMat
      );
      scene.add(ringTube);
    }

    // =========================================================================
    // INSTANCED MESH PHOTON PACKETS (120 Instanced Micro-Octahedra along Curves)
    // =========================================================================
    const PHOTON_COUNT = 120;
    const photonGeo = trackGeo(new THREE.OctahedronGeometry(0.085, 0));
    const photonMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0xffffff,
        emissive: 0xffffff,
        emissiveIntensity: 0.9,
        roughness: 0.15,
        metalness: 0.2,
      })
    );
    const photons = new THREE.InstancedMesh(photonGeo, photonMat, PHOTON_COUNT);
    photons.frustumCulled = false;

    interface PhotonState {
      curveIdx: number;
      t: number;
      speed: number;
      direction: 1 | -1;
      hostile: boolean;
    }

    const photonStates: PhotonState[] = Array.from({ length: PHOTON_COUNT }, (_, idx) => ({
      curveIdx: idx % conduitCurves.length,
      t: Math.random(),
      speed: 0.16 + Math.random() * 0.26,
      direction: idx % 2 === 0 ? 1 : -1,
      hostile: idx % 5 === 0,
    }));

    photons.instanceColor = new THREE.InstancedBufferAttribute(
      new Float32Array(PHOTON_COUNT * 3),
      3
    );
    scene.add(photons);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Snapshot export callback
    stateRef.current.captureSnapshot = () => {
      renderer.render(scene, camera);
      const url = renderer.domElement.toDataURL('image/png');
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-webgl-3d-core-${new Date().toISOString().slice(0, 10)}.png`;
      a.click();
    };

    // ResizeObserver for crisp responsive viewport
    const resizeObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(320, Math.floor(entry.contentRect.width));
        const h = Math.max(320, Math.floor(entry.contentRect.height));
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
      }
    });
    resizeObserver.observe(container);

    // Animation loop with software-WebGL afterDraw pacing
    let frameId = 0;
    let disposed = false;
    let currentExploded = 0;
    const clock = new THREE.Clock();

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const status = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (status === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const delta = Math.min(clock.getDelta(), 0.1);
      const st = stateRef.current;
      const pal = THEME_PALETTES[st.themePreset];

      // Smoothly update theme & surge colors
      const activePrimary = st.attackSurge ? pal.hostile : pal.primary;
      coreEmissiveMat.color.setHex(activePrimary);
      coreEmissiveMat.emissive.setHex(activePrimary);
      ringSecondaryMat.color.setHex(pal.secondary);
      ringSecondaryMat.emissive.setHex(pal.secondary);
      spokeConduitMat.emissive.setHex(activePrimary);
      ringConduitMat.emissive.setHex(pal.accent);
      radarRingMat.color.setHex(activePrimary);
      radarRingMat.emissive.setHex(activePrimary);
      (radarBeamMesh.material as THREE.MeshBasicMaterial).color.setHex(activePrimary);
      rimLight.color.setHex(activePrimary);
      for (let i = 0; i < nodeCapMaterials.length; i++) {
        nodeCapMaterials[i].color.setHex(i % 2 === 0 ? activePrimary : pal.secondary);
        nodeCapMaterials[i].emissive.setHex(i % 2 === 0 ? activePrimary : pal.secondary);
      }

      // Smoothly damp exploded view separation
      currentExploded = THREE.MathUtils.damp(currentExploded, st.explodedTarget, 6.5, delta);
      collar.position.y = 0.47 + currentExploded * 0.45;
      coreCrystal.position.y = 1.42 + currentExploded * 1.15;
      crystalEdges.position.y = coreCrystal.position.y;
      gyroRingA.position.y = 1.42 + currentExploded * 1.55;
      gyroRingB.position.y = 1.42 + currentExploded * 0.85;
      shieldDome.position.y = 1.42 + currentExploded * 2.15;

      // Smoothly damp camera preset transitions
      if (st.cameraTransitionActive) {
        const preset = CAMERA_PRESETS[st.cameraPreset];
        _targetPos.set(...preset.pos);
        _targetLook.set(...preset.target);
        const factor = 1 - Math.exp(-5.5 * delta);
        camera.position.lerp(_targetPos, factor);
        controls.target.lerp(_targetLook, factor);
        if (
          camera.position.distanceTo(_targetPos) < 0.04 &&
          controls.target.distanceTo(_targetLook) < 0.04
        ) {
          st.cameraTransitionActive = false;
        }
      }

      // Advance kinematic rotation & instanced photons
      if (st.isPlaying) {
        const spinMult = st.attackSurge ? 2.1 : 1.0;
        coreCrystal.rotation.y += delta * 0.65 * spinMult;
        coreCrystal.rotation.x += delta * 0.25 * spinMult;
        crystalEdges.rotation.y -= delta * 0.42 * spinMult;
        gyroRingA.rotation.x += delta * 0.72 * spinMult;
        gyroRingA.rotation.y += delta * 0.35 * spinMult;
        gyroRingB.rotation.z -= delta * 0.58 * spinMult;
        gyroRingB.rotation.x -= delta * 0.28 * spinMult;
        radarBeamMesh.rotation.z -= delta * 0.85 * spinMult;

        for (let i = 0; i < PHOTON_COUNT; i++) {
          const ps = photonStates[i];
          ps.t += delta * ps.speed * ps.direction * (st.attackSurge ? 1.85 : 1.0);
          if (ps.t > 1) ps.t -= 1;
          if (ps.t < 0) ps.t += 1;
        }
      }

      // Update InstancedMesh matrices & colors (zero GC)
      for (let i = 0; i < PHOTON_COUNT; i++) {
        const ps = photonStates[i];
        conduitCurves[ps.curveIdx].getPointAt(ps.t, _vec3);
        _dummy.position.copy(_vec3);
        const sc = ps.hostile && st.attackSurge ? 1.35 : 0.95;
        _dummy.scale.setScalar(sc);
        _dummy.rotation.set(ps.t * Math.PI * 2, ps.t * Math.PI, 0);
        _dummy.updateMatrix();
        photons.setMatrixAt(i, _dummy.matrix);

        if (ps.hostile) {
          _color.setHex(pal.hostile);
        } else if (ps.curveIdx % 2 === 0) {
          _color.setHex(pal.primary);
        } else {
          _color.setHex(pal.accent);
        }
        photons.setColorAt(i, _color);
      }
      photons.instanceMatrix.needsUpdate = true;
      if (photons.instanceColor) photons.instanceColor.needsUpdate = true;

      controls.update();
      renderer.render(scene, camera);

      if (isSoftwareGl) afterDraw(tick);
      else frameId = window.requestAnimationFrame(tick);
    }

    tick();

    return () => {
      disposed = true;
      window.cancelAnimationFrame(frameId);
      window.clearTimeout(frameId);
      resizeObserver.disconnect();
      controls.dispose();
      envTarget.dispose();
      geometries.forEach((g) => g.dispose());
      materials.forEach((m) => m.dispose());
      textures.forEach((t) => t.dispose());
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  if (webglError) {
    return (
      <div className="p-6 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono text-amber-300">
        {webglError}
      </div>
    );
  }

  return (
    <div
      data-testid="sovereign-webgl-3d-core"
      className="relative w-full h-[460px] sm:h-[520px] rounded-xl overflow-hidden border border-slate-800 bg-slate-950"
    >
      {/* Dedicated Isolated WebGL Canvas Container */}
      <div ref={mountRef} className="w-full h-full" />

      {/* Minimal Top-Left Spec Badge (solid rgba surface, no backdrop-filter over WebGL) */}
      <div className="pointer-events-none absolute top-3.5 left-3.5 px-3 py-1.5 rounded-lg bg-slate-950/90 border border-slate-800 font-mono text-[11px] flex flex-wrap items-center gap-2 text-slate-200">
        <span className="text-cyan-300 font-bold">WEBGL 3D · SOVEREIGN CYBER-CORE</span>
        <span aria-hidden="true" className="text-slate-600">·</span>
        <span className="text-slate-400">6 Enclave LSR Towers · 120 Instanced Photons</span>
        <span aria-hidden="true" className="text-slate-600">·</span>
        <span className={attackSurge ? 'text-rose-400 font-bold' : 'text-emerald-400 font-semibold'}>
          {attackSurge ? 'SURGE SHIELD' : 'DRAG TO ORBIT'}
        </span>
      </div>

      {/* Collapsible Unified Bottom Control Dock (Zero Viewport Occlusion) */}
      <div className="absolute bottom-3.5 left-1/2 -translate-x-1/2 w-[94%] max-w-[880px] flex flex-col items-center">
        <button
          type="button"
          onClick={() => setDockCollapsed((v) => !v)}
          className="px-3 py-1 rounded-t-lg bg-slate-950/95 border border-b-0 border-slate-700 text-[10px] font-mono text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer transition-colors"
        >
          {dockCollapsed ? (
            <>
              <ChevronUp className="w-3 h-3" />
              <span>{isFr ? 'Afficher Contrôles 3D' : 'Show 3D Controls'}</span>
            </>
          ) : (
            <>
              <ChevronDown className="w-3 h-3" />
              <span>{isFr ? 'Masquer Contrôles' : 'Hide Controls'}</span>
            </>
          )}
        </button>

        {!dockCollapsed && (
          <div className="w-full rounded-xl bg-slate-950/95 border border-slate-700/90 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 font-mono text-[11px] shadow-2xl">
            {/* Camera Presets */}
            <div className="flex items-center gap-1">
              {(
                [
                  { id: 'overview', label: 'Overview' },
                  { id: 'core', label: 'Core' },
                  { id: 'top', label: 'Top' },
                  { id: 'hero', label: 'Hero' },
                  { id: 'stealth', label: 'Stealth' },
                ] as const
              ).map((cam) => (
                <button
                  key={cam.id}
                  type="button"
                  onClick={() => handleSelectCameraPreset(cam.id)}
                  className={`px-2 py-1 rounded border cursor-pointer transition-colors whitespace-nowrap ${
                    cameraPreset === cam.id
                      ? 'bg-cyan-950 border-cyan-500/70 text-cyan-200 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {cam.label}
                </button>
              ))}
            </div>

            {/* Exploded Defense Layers Slider */}
            <div className="flex items-center gap-2 text-slate-300">
              <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="text-[10px] text-slate-400 uppercase">
                {isFr ? 'Éclaté' : 'Explode'}
              </span>
              <input
                type="range"
                min={0}
                max={100}
                value={explodedPct}
                onChange={(e) => setExplodedPct(Number(e.target.value))}
                className="w-20 accent-cyan-400 cursor-pointer"
              />
              <span className="tabular-nums text-cyan-300 w-8">{explodedPct}%</span>
            </div>

            {/* Material Finish Swatches */}
            <div className="flex items-center gap-1">
              {(['cyan', 'blackops', 'thermal', 'titanium'] as const).map((tId) => (
                <button
                  key={tId}
                  type="button"
                  onClick={() => setThemePreset(tId)}
                  className={`px-2 py-1 rounded border cursor-pointer transition-colors whitespace-nowrap ${
                    themePreset === tId
                      ? tId === 'blackops'
                        ? 'bg-emerald-950 border-emerald-500/80 text-emerald-200 font-semibold'
                        : 'bg-slate-800 border-cyan-500/70 text-slate-100 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {THEME_PALETTES[tId].label.split(' ')[0]}
                </button>
              ))}
            </div>

            {/* Playback, Surge & Snapshot */}
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setIsPlaying((v) => !v)}
                className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 cursor-pointer"
                title={isPlaying ? 'Pause' : 'Play'}
              >
                {isPlaying ? <Pause className="w-3.5 h-3.5 text-cyan-400" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}
              </button>
              <button
                type="button"
                onClick={() => setAttackSurge((v) => !v)}
                className={`px-2 py-1 rounded border inline-flex items-center gap-1 cursor-pointer ${
                  attackSurge
                    ? 'bg-rose-950 border-rose-500/80 text-rose-200 font-bold'
                    : 'bg-slate-900 border-slate-700 text-rose-300 hover:bg-slate-800'
                }`}
              >
                <Flame className="w-3 h-3" />
                <span>{attackSurge ? 'SURGE' : 'Surge'}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setExplodedPct(0);
                  handleSelectCameraPreset('overview');
                }}
                className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 cursor-pointer"
                title="Reset View"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => stateRef.current.captureSnapshot?.()}
                className="px-2.5 py-1 rounded bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold inline-flex items-center gap-1 cursor-pointer"
              >
                <Camera className="w-3 h-3" />
                <span>PNG</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
