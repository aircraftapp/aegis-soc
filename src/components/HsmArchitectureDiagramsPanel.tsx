import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Code2,
  Compass,
  Download,
  Film,
  Layers,
  Play,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { ThalesHsm7Node } from '../types/hsm';
import { encodeAnimatedGif } from '../lib/gifEncoder';

type DiagramMode = 'togaf' | 'archimate' | 'svg' | 'gif';
type ArchiMateLayerFilter = 'ALL' | 'MOTIVATION' | 'BUSINESS' | 'APPLICATION' | 'TECHNOLOGY';
type GifScenario =
  | 'rotation_ceremony'
  | 'ml_dsa_zeroization'
  | 'ntls_resync'
  | 'sovereign_eu_mesh';

interface HsmArchitectureDiagramsPanelProps {
  hsmNodes: ThalesHsm7Node[];
  onInspectNode?: (node: ThalesHsm7Node) => void;
}

interface TogafAdmPhase {
  id: string;
  code: string;
  title: string;
  sabsaLayer: string;
  color: string;
  angleDeg: number;
  deliverables: string;
  hsmBinding: string;
  compliance: string;
}

const TOGAF_ADM_PHASES: TogafAdmPhase[] = [
  {
    id: 'ADM-A',
    code: 'Phase A',
    title: 'Architecture Vision',
    sabsaLayer: 'Contextual Security',
    color: '#a78bfa',
    angleDeg: -90,
    deliverables: 'Sovereign EU Root-of-Trust Charter, Risk Appetite & Stakeholder Map',
    hsmBinding: 'Mandates FIPS 140-3 L3 non-extractable keys & zero US CLOUD Act exposure',
    compliance: 'NIS2 Art. 21 · DORA Art. 5 · ANSSI SecNumCloud 3.2',
  },
  {
    id: 'ADM-B',
    code: 'Phase B',
    title: 'Business Architecture',
    sabsaLayer: 'Conceptual / Governance',
    color: '#fbbf24',
    angleDeg: -45,
    deliverables: '3-of-5 Shamir Quorum Dual-Custody Ceremony SOPs & Four-Eyes Break-Glass PAM',
    hsmBinding: 'Separates CISO, Cryptographic Officer & External eIDAS Auditor roles',
    compliance: 'ISO 27001 A.8.24 · DORA Art. 9 · LPM OIV',
  },
  {
    id: 'ADM-C',
    code: 'Phase C',
    title: 'Information Systems (Data & App)',
    sabsaLayer: 'Logical / Cryptographic',
    color: '#22d3ee',
    angleDeg: 0,
    deliverables: 'PKCS#11 v3.0 Cryptoki Broker, ML-DSA-65 X.509 PKI & CycloneDX CBOM',
    hsmBinding: 'Routes C_GenerateKeyPair / C_WrapKey / ML-DSA-65 signing across HA slots',
    compliance: 'NIST FIPS 203 / 204 / 205 · PKCS#11 v3.0',
  },
  {
    id: 'ADM-D',
    code: 'Phase D',
    title: 'Technology Architecture',
    sabsaLayer: 'Physical & Hardware',
    color: '#34d399',
    angleDeg: 45,
    deliverables: '4-Node Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Cluster (Paris, Frankfurt, Amsterdam, Lux)',
    hsmBinding: 'NTLS mutual-TLS replication, active tamper mesh & optical QKD fallback',
    compliance: 'FIPS 140-3 Level 3 · BSI C5 · ETSI GS QKD 014',
  },
  {
    id: 'ADM-E',
    code: 'Phase E',
    title: 'Opportunities & Solutions',
    sabsaLayer: 'Component Selection',
    color: '#38bdf8',
    angleDeg: 90,
    deliverables: 'Dassault Systèmes OUTSCALE, OVHcloud & Bare-Metal On-Prem HYOK Blueprints',
    hsmBinding: 'Eliminates hyperscaler KMS lock-in with customer-owned Open-Source HSM (NetHSM / SoftHSMv2) cages',
    compliance: 'EUCS High · Gaia-X · Schrems II Immunity',
  },
  {
    id: 'ADM-F',
    code: 'Phase F',
    title: 'Migration Planning',
    sabsaLayer: 'PQC Transition Wave',
    color: '#818cf8',
    angleDeg: 135,
    deliverables: '3-Wave Crypto-Agile Cutover (RSA-2048 -> Hybrid X25519+ML-KEM -> CNSA 2.0)',
    hsmBinding: 'Zero-downtime dual-slot wrapping & retired legacy partition zeroization',
    compliance: 'NIST IR 8547 · ANSSI 2026–2030 PQC Roadmap',
  },
  {
    id: 'ADM-G',
    code: 'Phase G',
    title: 'Implementation Governance',
    sabsaLayer: 'Operational Assurance',
    color: '#fb7185',
    angleDeg: 180,
    deliverables: 'Continuous ML-DSA-65 Chain Verification & NIST SP 800-88 Zeroization Audits',
    hsmBinding: 'Immutable SHA-256 WORM receipts sealed in Firestore #22 & Ceph Object Lock',
    compliance: 'NIST SP 800-88 Rev. 1 · DORA Art. 26 TLPT',
  },
  {
    id: 'ADM-H',
    code: 'Phase H',
    title: 'Architecture Change Mgmt',
    sabsaLayer: 'Continuous Resilience',
    color: '#10b981',
    angleDeg: 225,
    deliverables: 'Automated 90-Day Key Rotation, NTLS Drift Remediation & Firmware Attestation',
    hsmBinding: 'Live pulsing health rings detect thermal, battery, or NTLS drift sub-second',
    compliance: 'EU CRA Art. 14 · Continuous SOC Governance',
  },
];

interface ArchiMateElement {
  id: string;
  layer: Exclude<ArchiMateLayerFilter, 'ALL'>;
  stereotype: string;
  togafPhase: string;
  name: string;
  x: number;
  y: number;
  w: number;
  h: number;
  relationSummary: string;
  description: string;
}

const ARCHIMATE_ELEMENTS: ArchiMateElement[] = [
  // Motivation Layer (Purple)
  {
    id: 'AM-MOT-1',
    layer: 'MOTIVATION',
    stereotype: 'Requirement',
    togafPhase: 'TOGAF Phase A',
    name: 'EU DORA Art. 9 Crypto',
    x: 56,
    y: 52,
    w: 185,
    h: 52,
    relationSummary: 'Realized by 3-of-5 Shamir Quorum Key Ceremony & PKCS#11 Broker',
    description:
      'Mandates cryptographic key lifecycle governance, 90-day rotation, and verifiable provenance across EU financial entities.',
  },
  {
    id: 'AM-MOT-2',
    layer: 'MOTIVATION',
    stereotype: 'Constraint',
    togafPhase: 'TOGAF Phase A/E',
    name: 'ANSSI SecNumCloud 3.2',
    x: 266,
    y: 52,
    w: 190,
    h: 52,
    relationSummary: 'Governs Sovereign EU Data Centers & HYOK HSM-7 Partitions',
    description:
      'Enforces European legal immunity against extraterritorial US CLOUD Act orders and mandates FIPS 140-3 Level 3 root custody.',
  },
  {
    id: 'AM-MOT-3',
    layer: 'MOTIVATION',
    stereotype: 'Goal',
    togafPhase: 'TOGAF Phase F',
    name: 'ML-DSA-65 & ML-KEM Root',
    x: 482,
    y: 52,
    w: 188,
    h: 52,
    relationSummary: 'Realized by FIPS 203/204 Hardware Signing & KEM Keys',
    description:
      'Eliminates harvest-now-decrypt-later exposure and quantum signature forgery across sovereign firewall tunnels and WORM archives.',
  },
  {
    id: 'AM-MOT-4',
    layer: 'MOTIVATION',
    stereotype: 'Principle',
    togafPhase: 'TOGAF Phase G',
    name: 'NIST 800-88 Zeroization',
    x: 696,
    y: 52,
    w: 192,
    h: 52,
    relationSummary: 'Enforced by Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Mesh & Purge Audits',
    description:
      'Guarantees plaintext private keys never leave FIPS 140-3 L3 boundaries and retired slots scrub to 0.000 bits residual entropy.',
  },

  // Business Layer (Amber / Yellow)
  {
    id: 'AM-BUS-1',
    layer: 'BUSINESS',
    stereotype: 'Business Process',
    togafPhase: 'TOGAF Phase B',
    name: '3-of-5 Shamir Quorum Key Ceremony',
    x: 56,
    y: 146,
    w: 235,
    h: 54,
    relationSummary: 'Triggered by CISO / SecOps · Realizes DORA Art. 9',
    description:
      'Dual-custody hardware PED smartcard authorization required before generating, rotating, or zeroizing Tier-0 KEK/Root keys.',
  },
  {
    id: 'AM-BUS-2',
    layer: 'BUSINESS',
    stereotype: 'Business Role',
    togafPhase: 'TOGAF Phase B',
    name: 'CISO & Partition Officers',
    x: 326,
    y: 146,
    w: 225,
    h: 54,
    relationSummary: 'Assigned to PED Ceremony & Four-Eyes Break-Glass Review',
    description:
      'Enforces separation of duties between Cryptographic Officers, SOC Leads, and Compliance Auditors.',
  },
  {
    id: 'AM-BUS-3',
    layer: 'BUSINESS',
    stereotype: 'Business Object',
    togafPhase: 'TOGAF Phase G',
    name: 'WORM Proof & Zeroize Log',
    x: 586,
    y: 146,
    w: 302,
    h: 54,
    relationSummary: 'Accessed by Auditors · Sealed with ML-DSA-65 + SHA-256',
    description:
      'Append-only cryptographic proof chain recording key fingerprint transitions, ML-DSA-65 chains, and partition zeroization proofs.',
  },

  // Application Layer (Sky / Cyan)
  {
    id: 'AM-APP-1',
    layer: 'APPLICATION',
    stereotype: 'Application Component',
    togafPhase: 'TOGAF Phase C',
    name: 'RBAC/ABAC PDP & ML-DSA CA',
    x: 56,
    y: 244,
    w: 235,
    h: 56,
    relationSummary: 'Serves Business Roles · Validates X.509 ML-DSA-65 Chains',
    description:
      'Evaluates XACML 3.0 Deny-Overrides policies and continuously verifies 4-tier ML-DSA-65 signing certificate chains.',
  },
  {
    id: 'AM-APP-2',
    layer: 'APPLICATION',
    stereotype: 'Application Service',
    togafPhase: 'TOGAF Phase C',
    name: 'PKCS#11 v3.0 Cryptoki API',
    x: 326,
    y: 244,
    w: 255,
    h: 56,
    relationSummary: 'Invokes C_GenerateKeyPair / C_WrapKey / C_DestroyObject',
    description:
      'Vendor-neutral Cryptoki v3.0 abstraction bridging OpenSSL 3.5 OQS-Provider, WireGuard PSK rotation, and HSM slots.',
  },
  {
    id: 'AM-APP-3',
    layer: 'APPLICATION',
    stereotype: 'Application Component',
    togafPhase: 'TOGAF Phase G/H',
    name: 'Proof Inspector & Zeroize Audit',
    x: 616,
    y: 244,
    w: 272,
    h: 56,
    relationSummary: 'Writes immutable receipts to Firestore #22 & WORM Archive',
    description:
      'Computes live Web Crypto SHA-256 ceremony envelopes, verifies ML-DSA-65 certs, and audits FIPS 140-3 zeroization logs.',
  },

  // Technology & Physical Layer (Emerald)
  {
    id: 'AM-TEC-1',
    layer: 'TECHNOLOGY',
    stereotype: 'Node / HSM Device',
    togafPhase: 'TOGAF Phase D',
    name: 'Open-Source HSM (NetHSM / SoftHSMv2) Paris (0x0001)',
    x: 56,
    y: 344,
    w: 192,
    h: 58,
    relationSummary: 'Primary Root & ML-KEM-1024 KEK · Paris La Défense Cage',
    description:
      'Open-Source HSM (Nitrokey NetHSM / CrypTech) A790 hosting primary PQC KEK partition inside ANSSI SecNumCloud Paris enclave.',
  },
  {
    id: 'AM-TEC-2',
    layer: 'TECHNOLOGY',
    stereotype: 'Node / HSM Device',
    togafPhase: 'TOGAF Phase D',
    name: 'Open-Source HSM (NetHSM / SoftHSMv2) Frankfurt (0x0002)',
    x: 268,
    y: 344,
    w: 196,
    h: 58,
    relationSummary: 'Active HA Standby & ML-DSA-65 Root CA · BSI C5 Vault',
    description:
      'Synchronized over NTLS mutual-TLS with sub-2ms key-wrap latency inside Frankfurt DE-CIX sovereign vault.',
  },
  {
    id: 'AM-TEC-3',
    layer: 'TECHNOLOGY',
    stereotype: 'Node / HSM Device',
    togafPhase: 'TOGAF Phase D',
    name: 'Open-Source HSM (NetHSM / SoftHSMv2) Amsterdam (0x0003)',
    x: 484,
    y: 344,
    w: 196,
    h: 58,
    relationSummary: 'Edge mTLS & WireGuard Session Wrap · Equinix AM5',
    description:
      'Dedicated edge signing partition accelerating AES-256-KWP WireGuard session keys for European ingress.',
  },
  {
    id: 'AM-TEC-4',
    layer: 'TECHNOLOGY',
    stereotype: 'Node / HSM Device',
    togafPhase: 'TOGAF Phase D',
    name: 'Open-Source HSM (NetHSM / SoftHSMv2) Luxembourg (0x0004)',
    x: 700,
    y: 344,
    w: 188,
    h: 58,
    relationSummary: 'Sovereign DR & SLH-DSA WORM Signer · Betzdorf',
    description:
      'Cold escrow and stateless hash-based signature vault providing geographic disaster recovery across EU borders.',
  },
];

const ARCHIMATE_EDGES: Array<{ from: string; to: string; label: string; dashed?: boolean }> = [
  { from: 'AM-BUS-1', to: 'AM-MOT-1', label: 'Realizes', dashed: true },
  { from: 'AM-BUS-2', to: 'AM-BUS-1', label: 'Executes' },
  { from: 'AM-BUS-1', to: 'AM-BUS-3', label: 'Seals' },
  { from: 'AM-APP-1', to: 'AM-BUS-2', label: 'Serves' },
  { from: 'AM-APP-1', to: 'AM-APP-2', label: 'Authorizes' },
  { from: 'AM-APP-2', to: 'AM-APP-3', label: 'Emits Proof' },
  { from: 'AM-APP-3', to: 'AM-BUS-3', label: 'Persists' },
  { from: 'AM-TEC-1', to: 'AM-APP-2', label: 'PKCS#11' },
  { from: 'AM-TEC-2', to: 'AM-APP-2', label: 'NTLS HA' },
  { from: 'AM-TEC-3', to: 'AM-APP-2', label: 'Edge Wrap' },
  { from: 'AM-TEC-4', to: 'AM-APP-3', label: 'SLH-DSA' },
];

function getLayerPalette(layer: Exclude<ArchiMateLayerFilter, 'ALL'>) {
  switch (layer) {
    case 'MOTIVATION':
      return {
        fill: '#2e1065',
        stroke: '#a78bfa',
        text: '#ede9fe',
        sub: '#c4b5fd',
        bandLabel: 'MOTIVATION & TOGAF PHASE A VISION',
      };
    case 'BUSINESS':
      return {
        fill: '#451a03',
        stroke: '#fbbf24',
        text: '#fef3c7',
        sub: '#fde68a',
        bandLabel: 'BUSINESS & TOGAF PHASE B GOVERNANCE',
      };
    case 'APPLICATION':
      return {
        fill: '#083344',
        stroke: '#22d3ee',
        text: '#ecfeff',
        sub: '#67e8f9',
        bandLabel: 'APPLICATION & TOGAF PHASE C PKCS#11 / ML-DSA-65',
      };
    case 'TECHNOLOGY':
      return {
        fill: '#064e3b',
        stroke: '#34d399',
        text: '#ecfdf5',
        sub: '#6ee7b7',
        bandLabel: 'TECHNOLOGY & TOGAF PHASE D OPEN-SOURCE HSM HA',
      };
  }
}

function buildArchiMateOpenExchangeXml(hsmNodes: ThalesHsm7Node[]): string {
  const esc = (s: string) =>
    s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');

  const elementsXml = ARCHIMATE_ELEMENTS.map((el) => {
    const xsiType =
      el.layer === 'MOTIVATION'
        ? 'Requirement'
        : el.layer === 'BUSINESS'
        ? 'BusinessProcess'
        : el.layer === 'APPLICATION'
        ? 'ApplicationComponent'
        : 'Node';
    return `    <element identifier="${esc(el.id)}" xsi:type="${xsiType}">
      <name xml:lang="en">${esc(el.name)}</name>
      <documentation xml:lang="en">[${esc(el.togafPhase)}] ${esc(el.description)}</documentation>
    </element>`;
  }).join('\n');

  const togafXml = TOGAF_ADM_PHASES.map(
    (p) =>
      `    <element identifier="${esc(p.id)}" xsi:type="WorkPackage">
      <name xml:lang="en">TOGAF 10 ${esc(p.code)}: ${esc(p.title)}</name>
      <documentation xml:lang="en">${esc(p.sabsaLayer)} | ${esc(p.deliverables)} | ${esc(p.compliance)}</documentation>
    </element>`
  ).join('\n');

  const liveNodeProps = hsmNodes
    .map(
      (n) =>
        `    <!-- Live HSM-7 Telemetry: ${esc(n.nodeId)} | Slot ${esc(n.slotId)} | State ${esc(n.haState)} | ML-DSA-65 ${esc(n.mlDsa65CertSerial)} | Key ${esc(n.activeKeyLabel)} v${n.rotationCount} -->`
    )
    .join('\n');

  const relsXml = ARCHIMATE_EDGES.map(
    (e, idx) =>
      `    <relationship identifier="REL-${idx + 1}" source="${esc(e.from)}" target="${esc(e.to)}" xsi:type="Serving">
      <name xml:lang="en">${esc(e.label)}</name>
    </relationship>`
  ).join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<model xmlns="http://www.opengroup.org/xsd/archimate/3.0/"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       identifier="aegiscore-togaf10-oss-hsm-archimate-32">
  <name xml:lang="en">AegisCore TOGAF 10 ADM + ArchiMate 3.2 Open-Source HSM (Nitrokey NetHSM / CrypTech) &amp; ML-DSA-65 Architecture</name>
  <documentation xml:lang="en">Open Group TOGAF 10 ADM &amp; ArchiMate 3.2 Exchange Model generated from live AegisCore PKCS#11 Key Management Console.</documentation>
  <elements>
${liveNodeProps}
${elementsXml}
${togafXml}
  </elements>
  <relationships>
${relsXml}
  </relationships>
</model>`;
}

/**
 * Renders 24 crisp frames of the Open-Source HSM (NetHSM / CrypTech) HA Cluster, ML-DSA-65 Chain & Zeroization flow
 * onto an offscreen canvas and encodes a genuine animated GIF89a Blob.
 */
function synthesizeHsmAnimatedGif(
  hsmNodes: ThalesHsm7Node[],
  scenario: GifScenario,
  fps: number
): { blob: Blob; width: number; height: number; frameCount: number } {
  const width = 640;
  const height = 340;
  const frameCount = 24;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('2D canvas unavailable for GIF synthesis');
  }

  const frames: ImageData[] = [];
  const nodeCoords = [
    { x: 105, y: 245, short: 'PAR-01', city: 'Paris' },
    { x: 250, y: 245, short: 'FRA-02', city: 'Frankfurt' },
    { x: 395, y: 245, short: 'AMS-03', city: 'Amsterdam' },
    { x: 535, y: 245, short: 'LUX-04', city: 'Luxembourg' },
  ];

  const scenarioTitle =
    scenario === 'ml_dsa_zeroization'
      ? 'ML-DSA-65 CERT CHAIN + FIPS 140-3 ZEROIZATION · GIF89a'
      : scenario === 'rotation_ceremony'
      ? 'PKCS#11 v3.0 KEY ROTATION CEREMONY · LIVE GIF89a'
      : scenario === 'ntls_resync'
      ? 'NTLS HA QUORUM & 3-OF-5 PED VERIFICATION · LIVE GIF89a'
      : 'TOGAF 10 EU SOVEREIGN MULTI-DC MESH · LIVE GIF89a';

  for (let f = 0; f < frameCount; f++) {
    const t = f / frameCount; // 0..1

    // Background & technical grid
    ctx.fillStyle = '#020617';
    ctx.fillRect(0, 0, width, height);

    ctx.strokeStyle = '#0f172a';
    ctx.lineWidth = 1;
    for (let gx = 0; gx < width; gx += 32) {
      ctx.beginPath();
      ctx.moveTo(gx, 0);
      ctx.lineTo(gx, height);
      ctx.stroke();
    }
    for (let gy = 0; gy < height; gy += 32) {
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(width, gy);
      ctx.stroke();
    }

    // Header Bar
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, width, 34);
    ctx.strokeStyle = '#1e293b';
    ctx.beginPath();
    ctx.moveTo(0, 34);
    ctx.lineTo(width, 34);
    ctx.stroke();

    ctx.fillStyle = scenario === 'ml_dsa_zeroization' ? '#fb7185' : '#22d3ee';
    ctx.font = 'bold 10.5px monospace';
    ctx.fillText(scenarioTitle, 14, 21);

    ctx.fillStyle = '#34d399';
    ctx.font = '10px monospace';
    ctx.fillText(`FRAME ${String(f + 1).padStart(2, '0')}/${frameCount} · TOGAF 10`, 464, 21);

    // Top Control Plane Boxes
    const topBoxes =
      scenario === 'ml_dsa_zeroization'
        ? [
            { x: 24, y: 54, w: 168, h: 48, title: 'ML-DSA-87 ROOT CA', sub: 'FIPS 204 OID .3.19', color: '#a78bfa' },
            { x: 224, y: 54, w: 192, h: 48, title: 'ML-DSA-65 VERIFIER', sub: '1952B PK · OCSP Good', color: '#22d3ee' },
            { x: 448, y: 54, w: 168, h: 48, title: 'ZEROIZATION AUDIT', sub: 'NIST 800-88 · 0.000b', color: '#f43f5e' },
          ]
        : [
            { x: 24, y: 54, w: 168, h: 48, title: 'TOGAF ADM / PDP', sub: '3-of-5 Shamir Quorum Quorum', color: '#a78bfa' },
            { x: 224, y: 54, w: 192, h: 48, title: 'PKCS#11 v3.0 BROKER', sub: 'C_GenerateKeyPair / Wrap', color: '#22d3ee' },
            { x: 448, y: 54, w: 168, h: 48, title: 'WORM PROVENANCE', sub: 'SHA-256 + Firestore', color: '#34d399' },
          ];

    for (const box of topBoxes) {
      ctx.fillStyle = '#0f172a';
      ctx.fillRect(box.x, box.y, box.w, box.h);
      ctx.strokeStyle = box.color;
      ctx.lineWidth = 1.5;
      ctx.strokeRect(box.x, box.y, box.w, box.h);

      ctx.fillStyle = '#f1f5f9';
      ctx.font = 'bold 11px monospace';
      ctx.fillText(box.title, box.x + 10, box.y + 20);
      ctx.fillStyle = '#94a3b8';
      ctx.font = '10px monospace';
      ctx.fillText(box.sub, box.x + 10, box.y + 37);
    }

    // Animated horizontal packet between boxes
    ctx.strokeStyle = '#334155';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(192, 78);
    ctx.lineTo(224, 78);
    ctx.moveTo(416, 78);
    ctx.lineTo(448, 78);
    ctx.stroke();

    const p1x = 192 + ((t * 2) % 1) * 32;
    ctx.fillStyle = '#22d3ee';
    ctx.beginPath();
    ctx.arc(p1x, 78, 3.5, 0, Math.PI * 2);
    ctx.fill();

    const p2x = 416 + (((t * 2) + 0.5) % 1) * 32;
    ctx.fillStyle = scenario === 'ml_dsa_zeroization' ? '#fb7185' : '#34d399';
    ctx.beginPath();
    ctx.arc(p2x, 78, 3.5, 0, Math.PI * 2);
    ctx.fill();

    // NTLS HA Mesh Bus
    ctx.strokeStyle = '#0e7490';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(nodeCoords[0].x, 165);
    ctx.lineTo(nodeCoords[3].x, 165);
    ctx.stroke();

    ctx.strokeStyle = '#22d3ee';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(320, 102);
    ctx.lineTo(320, 165);
    ctx.stroke();

    const dropY = 104 + ((t * 2) % 1) * 60;
    ctx.fillStyle = '#38bdf8';
    ctx.beginPath();
    ctx.arc(320, dropY, 4.5, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = '#083344';
    ctx.fillRect(218, 154, 204, 20);
    ctx.strokeStyle = '#22d3ee';
    ctx.lineWidth = 1;
    ctx.strokeRect(218, 154, 204, 20);
    ctx.fillStyle = '#a5f3fc';
    ctx.font = 'bold 9px monospace';
    ctx.fillText(
      scenario === 'ml_dsa_zeroization'
        ? 'ML-DSA-65 + TAMPER ZEROIZE BUS'
        : 'NTLS MUTUAL-TLS HA QUORUM BUS',
      230,
      167
    );

    // Draw 4 HSM-7 nodes with pulsing health rings
    for (let i = 0; i < 4; i++) {
      const nc = nodeCoords[i];
      const liveNode = hsmNodes[i];
      const isZeroWave =
        scenario === 'ml_dsa_zeroization' && Math.floor(t * 4) === i;
      const isDrift = liveNode?.haState === 'NTLS_DRIFT' && scenario !== 'ntls_resync';
      const accent = isZeroWave ? '#f43f5e' : isDrift ? '#f59e0b' : '#10b981';

      ctx.strokeStyle = accent;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(nc.x, 165);
      ctx.lineTo(nc.x, 208);
      ctx.stroke();

      const pt = (t + i * 0.22) % 1;
      const py = 166 + pt * 40;
      ctx.fillStyle = isZeroWave ? '#fb7185' : isDrift ? '#fbbf24' : '#34d399';
      ctx.beginPath();
      ctx.arc(nc.x, py, 3.8, 0, Math.PI * 2);
      ctx.fill();

      const pulsePhase = (t + i * 0.25) % 1;
      const ringRadius = 11 + pulsePhase * 12;
      ctx.strokeStyle = accent;
      ctx.lineWidth = 1.5;
      ctx.globalAlpha = Math.max(0.1, 1 - pulsePhase);
      ctx.beginPath();
      ctx.arc(nc.x + 42, nc.y - 16, ringRadius, 0, Math.PI * 2);
      ctx.stroke();
      ctx.globalAlpha = 1;

      ctx.fillStyle = '#0f172a';
      ctx.fillRect(nc.x - 62, nc.y - 36, 124, 78);
      ctx.strokeStyle = accent;
      ctx.lineWidth = 1.5;
      ctx.strokeRect(nc.x - 62, nc.y - 36, 124, 78);

      ctx.fillStyle = accent;
      ctx.beginPath();
      ctx.arc(nc.x + 42, nc.y - 16, 4.5, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = '#22d3ee';
      ctx.font = 'bold 10px monospace';
      ctx.fillText(`HSM7-${nc.short}`, nc.x - 54, nc.y - 17);

      ctx.fillStyle = '#f1f5f9';
      ctx.font = 'bold 10px monospace';
      ctx.fillText(nc.city, nc.x - 54, nc.y - 2);

      ctx.fillStyle = '#94a3b8';
      ctx.font = '9px monospace';
      ctx.fillText(
        `Slot ${liveNode?.slotId ?? `0x000${i + 1}`} · v${liveNode?.rotationCount ?? 10}`,
        nc.x - 54,
        nc.y + 14
      );

      ctx.fillStyle = isZeroWave ? '#fda4af' : isDrift ? '#fbbf24' : '#6ee7b7';
      ctx.font = 'bold 9px monospace';
      ctx.fillText(
        isZeroWave
          ? 'SCRUB 0.000b'
          : isDrift
          ? 'NTLS DRIFT'
          : `${(liveNode?.wrapLatencyMs ?? 1.4).toFixed(2)}ms SYNCED`,
        nc.x - 54,
        nc.y + 30
      );
    }

    // Bottom Status Telemetry Footer
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, height - 28, width, 28);
    ctx.strokeStyle = '#1e293b';
    ctx.beginPath();
    ctx.moveTo(0, height - 28);
    ctx.lineTo(width, height - 28);
    ctx.stroke();

    const activePhaseLabel =
      scenario === 'ml_dsa_zeroization'
        ? t < 0.33
          ? 'STAGE 1/3: ML-DSA-87 -> ML-DSA-65 X.509 CERT CHAIN VERIFIED'
          : t < 0.67
          ? 'STAGE 2/3: FIPS 140-3 STANDBY PARTITION SRAM ZEROIZATION SWEEP'
          : 'STAGE 3/3: 0.000 BITS RESIDUAL ENTROPY · SHA-256 WORM SEALED'
        : t < 0.33
        ? 'PHASE 1/3: 3-OF-5 SHAMIR M-OF-N QUORUM AUTHORIZATION'
        : t < 0.67
        ? 'PHASE 2/3: C_GENERATEKEYPAIR (ML-KEM-1024) + NTLS HA SYNC'
        : 'PHASE 3/3: WORM SHA-256 PROVENANCE RECEIPT SEALED';

    ctx.fillStyle = '#e2e8f0';
    ctx.font = '10px monospace';
    ctx.fillText(activePhaseLabel, 14, height - 10);

    ctx.fillStyle = '#67e8f9';
    ctx.fillText('FIPS 140-3 L3', 536, height - 10);

    frames.push(ctx.getImageData(0, 0, width, height));
  }

  const delayCs = Math.max(4, Math.round(100 / fps));
  const blob = encodeAnimatedGif(frames, delayCs);
  return { blob, width, height, frameCount };
}

export const HsmArchitectureDiagramsPanel: React.FC<HsmArchitectureDiagramsPanelProps> = ({
  hsmNodes,
  onInspectNode,
}) => {
  const [mode, setMode] = useState<DiagramMode>('togaf');
  const [selectedTogafId, setSelectedTogafId] = useState<string>('ADM-C');
  const [layerFilter, setLayerFilter] = useState<ArchiMateLayerFilter>('ALL');
  const [selectedArchiId, setSelectedArchiId] = useState<string>('AM-APP-2');
  const [gifScenario, setGifScenario] = useState<GifScenario>('ml_dsa_zeroization');
  const [gifFps, setGifFps] = useState<number>(10);
  const [gifUrl, setGifUrl] = useState<string | null>(null);
  const [gifSizeKb, setGifSizeKb] = useState<number>(0);
  const [isEncodingGif, setIsEncodingGif] = useState<boolean>(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const togafSvgRef = useRef<SVGSVGElement | null>(null);
  const archiSvgRef = useRef<SVGSVGElement | null>(null);
  const liveSvgRef = useRef<SVGSVGElement | null>(null);

  const selectedTogafPhase = useMemo(
    () => TOGAF_ADM_PHASES.find((p) => p.id === selectedTogafId) ?? TOGAF_ADM_PHASES[2],
    [selectedTogafId]
  );

  const selectedArchiElement = useMemo(
    () => ARCHIMATE_ELEMENTS.find((e) => e.id === selectedArchiId) ?? ARCHIMATE_ELEMENTS[0],
    [selectedArchiId]
  );

  const showExportToast = (msg: string) => {
    setExportNotice(msg);
    window.setTimeout(() => setExportNotice(null), 2600);
  };

  const regenerateGif = useCallback(() => {
    setIsEncodingGif(true);
    window.setTimeout(() => {
      try {
        const result = synthesizeHsmAnimatedGif(hsmNodes, gifScenario, gifFps);
        const nextUrl = URL.createObjectURL(result.blob);
        setGifUrl((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return nextUrl;
        });
        setGifSizeKb(Math.max(1, Math.round(result.blob.size / 1024)));
      } catch (err) {
        console.warn('[HsmArchitectureDiagramsPanel] GIF encode error:', err);
      } finally {
        setIsEncodingGif(false);
      }
    }, 30);
  }, [hsmNodes, gifScenario, gifFps]);

  useEffect(() => {
    if (mode === 'gif') {
      regenerateGif();
    }
  }, [mode, regenerateGif]);

  useEffect(() => {
    return () => {
      if (gifUrl) URL.revokeObjectURL(gifUrl);
    };
  }, [gifUrl]);

  const handleDownloadSvg = (svgElement: SVGSVGElement | null, filename: string) => {
    if (!svgElement) return;
    const serializer = new XMLSerializer();
    const raw = serializer.serializeToString(svgElement);
    const svgDoc = `<?xml version="1.0" encoding="UTF-8"?>\n${raw}`;
    const blob = new Blob([svgDoc], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showExportToast(`Downloaded ${filename}`);
  };

  const handleDownloadArchiMateXml = () => {
    const xml = buildArchiMateOpenExchangeXml(hsmNodes);
    const blob = new Blob([xml], { type: 'application/xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'aegiscore-togaf10-oss-hsm-archimate-3.2.xml';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showExportToast('Exported TOGAF 10 + ArchiMate 3.2 XML');
  };

  const handleDownloadGif = () => {
    if (!gifUrl) return;
    const link = document.createElement('a');
    link.href = gifUrl;
    link.download = `aegiscore-oss-hsm-${gifScenario}.gif`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    showExportToast(`Downloaded animated GIF (${gifSizeKb} KB)`);
  };

  const getElementCenter = (id: string) => {
    const el = ARCHIMATE_ELEMENTS.find((e) => e.id === id);
    if (!el) return { x: 0, y: 0 };
    return { x: el.x + el.w / 2, y: el.y + el.h / 2 };
  };

  return (
    <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
      {/* Header & 4-Mode Architecture Switcher */}
      <div className="px-4 py-3.5 border-b border-slate-800 bg-slate-950/60 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-cyan-300 uppercase tracking-wider">
            <Compass className="w-3.5 h-3.5 text-cyan-400" />
            <span>Enterprise Architecture Blueprints</span>
            <span className="text-slate-600">·</span>
            <span className="text-emerald-300">
              TOGAF 10 ADM · SABSA · ArchiMate 3.2 · Live SVG · GIF89a
            </span>
          </div>
          <h4 className="text-sm font-bold text-slate-100">
            Open-Source HSM (NetHSM / CrypTech) PKCS#11, ML-DSA-65 PKI &amp; Partition Zeroization Architecture Suite
          </h4>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex flex-wrap p-1 rounded-xl bg-slate-950 border border-slate-800">
            {(
              [
                { id: 'togaf', label: 'TOGAF 10 ADM', icon: Compass },
                { id: 'archimate', label: 'ArchiMate 3.2', icon: Layers },
                { id: 'svg', label: 'Live Vector SVG', icon: Code2 },
                { id: 'gif', label: 'GIF-Powered Cinema', icon: Film },
              ] as Array<{
                id: DiagramMode;
                label: string;
                icon: React.ComponentType<{ className?: string }>;
              }>
            ).map((tab) => {
              const Icon = tab.icon;
              const active = mode === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setMode(tab.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-cyan-500/15 border border-cyan-500/45 text-cyan-200'
                      : 'border border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {exportNotice && (
            <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-[11px] font-mono text-emerald-200">
              <Check className="w-3.5 h-3.5 text-emerald-400" />
              {exportNotice}
            </span>
          )}
        </div>
      </div>

      {/* ================================================================= */}
      {/* MODE 1: TOGAF 10 ADM + SABSA INTERACTIVE ARCHITECTURE CYCLE       */}
      {/* ================================================================= */}
      {mode === 'togaf' && (
        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-400">
              Click any TOGAF 10 ADM phase (A–H) on the cycle to inspect its SABSA security tier,
              HSM-7 PKCS#11 bindings, ML-DSA-65 PKI controls, and NIST SP 800-88 zeroization gates.
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleDownloadArchiMateXml}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/45 text-[11px] font-mono font-semibold text-purple-200 cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Export TOGAF + ArchiMate .XML</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  handleDownloadSvg(togafSvgRef.current, 'aegiscore-togaf10-adm-hsm7-sabsa.svg')
                }
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                <Download className="w-3 h-3 text-cyan-400" />
                <span>Download TOGAF .SVG</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="xl:col-span-8 rounded-xl bg-slate-950 border border-slate-800 p-2 overflow-x-auto">
              <svg
                ref={togafSvgRef}
                data-theme-aware="true"
                viewBox="0 0 820 420"
                className="w-full min-w-[620px] h-auto"
                role="img"
                aria-label="TOGAF 10 Architecture Development Method cycle mapped to Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11, ML-DSA-65 PKI, and Partition Zeroization"
              >
                <rect x="0" y="0" width="820" height="420" rx="10" fill="#020617" />

                {/* Preliminary Banner */}
                <rect
                  x="22"
                  y="14"
                  width="776"
                  height="38"
                  rx="8"
                  fill="#0f172a"
                  stroke="#334155"
                  strokeWidth="1.2"
                />
                <text
                  x="38"
                  y="37"
                  fill="#94a3b8"
                  fontSize="10"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  PRELIMINARY PHASE · EU SOVEREIGN GOVERNANCE CHARTER · SABSA + DORA + ANSSI SECNUMCLOUD 3.2 + FIPS 140-3 L3
                </text>

                {/* Orbital Cycle Ring */}
                <circle
                  cx="290"
                  cy="236"
                  r="134"
                  fill="none"
                  stroke="#1e293b"
                  strokeWidth="2.5"
                  strokeDasharray="6 4"
                />
                <circle
                  cx="290"
                  cy="236"
                  r="134"
                  fill="none"
                  stroke="#0284c7"
                  strokeOpacity="0.4"
                  strokeWidth="1.4"
                  className="packet-flow-stream"
                />

                {/* Central Requirements Management Core */}
                <circle
                  cx="290"
                  cy="236"
                  r="64"
                  fill="#082f49"
                  stroke="#22d3ee"
                  strokeWidth="2"
                />
                <text
                  x="290"
                  y="222"
                  textAnchor="middle"
                  fill="#67e8f9"
                  fontSize="9.5"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  REQUIREMENTS
                </text>
                <text
                  x="290"
                  y="238"
                  textAnchor="middle"
                  fill="#f8fafc"
                  fontSize="11"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  TOGAF 10 ADM
                </text>
                <text
                  x="290"
                  y="254"
                  textAnchor="middle"
                  fill="#a5f3fc"
                  fontSize="8.5"
                  fontFamily="monospace"
                >
                  HSM-7 · ML-DSA-65
                </text>
                <text
                  x="290"
                  y="268"
                  textAnchor="middle"
                  fill="#6ee7b7"
                  fontSize="8"
                  fontFamily="monospace"
                >
                  Zeroization Core
                </text>

                {/* 8 Interactive TOGAF ADM Phase Nodes */}
                {TOGAF_ADM_PHASES.map((phase) => {
                  const rad = (phase.angleDeg * Math.PI) / 180;
                  const cx = 290 + Math.cos(rad) * 134;
                  const cy = 236 + Math.sin(rad) * 134;
                  const isSel = selectedTogafId === phase.id;

                  return (
                    <g
                      key={phase.id}
                      onClick={() => setSelectedTogafId(phase.id)}
                      className="cursor-pointer"
                    >
                      <line
                        x1="290"
                        y1="236"
                        x2={cx}
                        y2={cy}
                        stroke={phase.color}
                        strokeOpacity={isSel ? 0.85 : 0.25}
                        strokeWidth={isSel ? 2 : 1}
                        strokeDasharray="3 3"
                      />
                      <circle
                        cx={cx}
                        cy={cy}
                        r={isSel ? 34 : 29}
                        fill="#0f172a"
                        stroke={isSel ? '#ffffff' : phase.color}
                        strokeWidth={isSel ? 2.4 : 1.6}
                      />
                      <text
                        x={cx}
                        y={cy - 4}
                        textAnchor="middle"
                        fill={phase.color}
                        fontSize="10"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {phase.code}
                      </text>
                      <text
                        x={cx}
                        y={cy + 10}
                        textAnchor="middle"
                        fill="#e2e8f0"
                        fontSize="7.6"
                        fontFamily="monospace"
                      >
                        {phase.title.split(' ')[0]}
                      </text>
                    </g>
                  );
                })}

                {/* Right Side: Live SABSA + EU Sovereign Enterprise Continuum Stack */}
                <rect
                  x="504"
                  y="68"
                  width="294"
                  height="332"
                  rx="10"
                  fill="#0b1324"
                  stroke="#1e293b"
                  strokeWidth="1.2"
                />
                <text
                  x="520"
                  y="90"
                  fill="#22d3ee"
                  fontSize="10"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  SABSA + TOGAF ENTERPRISE CONTINUUM
                </text>

                {[
                  {
                    tier: '1. Business & Regulatory (Ph A–B)',
                    detail: 'DORA Art. 9 · NIS2 · 3-of-5 Shamir Quorum Quorum',
                    color: '#a78bfa',
                    y: 106,
                  },
                  {
                    tier: '2. Cryptographic PKI (Ph C · Data)',
                    detail: 'ML-DSA-65 X.509 Chain · ML-KEM-1024',
                    color: '#22d3ee',
                    y: 162,
                  },
                  {
                    tier: '3. Open-Source HSM (NetHSM / CrypTech) HA (Ph D · Tech)',
                    detail: '4 EU Vaults · NTLS mTLS · CKA_EXTRACT=0',
                    color: '#34d399',
                    y: 218,
                  },
                  {
                    tier: '4. Sovereign Cloud & HYOK (Ph E–F)',
                    detail: 'Dassault OUTSCALE · OVHcloud · Bare-Metal',
                    color: '#fbbf24',
                    y: 274,
                  },
                  {
                    tier: '5. Zeroization & WORM (Ph G–H)',
                    detail: 'NIST 800-88 Purge · 0.000b · SHA-256 Log',
                    color: '#fb7185',
                    y: 330,
                  },
                ].map((row) => (
                  <g key={row.tier}>
                    <rect
                      x="520"
                      y={row.y}
                      width="262"
                      height="46"
                      rx="7"
                      fill="#0f172a"
                      stroke={row.color}
                      strokeOpacity="0.65"
                      strokeWidth="1.2"
                    />
                    <text
                      x="532"
                      y={row.y + 18}
                      fill={row.color}
                      fontSize="9.5"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {row.tier}
                    </text>
                    <text x="532" y={row.y + 34} fill="#cbd5e1" fontSize="8.8" fontFamily="monospace">
                      {row.detail}
                    </text>
                  </g>
                ))}
              </svg>
            </div>

            {/* Right: Selected TOGAF 10 Phase Inspector */}
            <div className="xl:col-span-4 rounded-xl bg-slate-950/90 border border-slate-800 p-4 flex flex-col justify-between space-y-4">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2 text-[10px] font-mono uppercase tracking-wider">
                  <span className="text-cyan-300 font-bold">
                    TOGAF 10 {selectedTogafPhase.code}
                  </span>
                  <span className="text-emerald-300">{selectedTogafPhase.sabsaLayer}</span>
                </div>
                <h5 className="text-base font-bold text-slate-100">{selectedTogafPhase.title}</h5>

                <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    ADM Deliverables
                  </div>
                  <div className="text-xs text-slate-200 leading-relaxed">
                    {selectedTogafPhase.deliverables}
                  </div>
                </div>

                <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Open-Source HSM (NetHSM / CrypTech) &amp; ML-DSA-65 Binding
                  </div>
                  <div className="text-xs text-cyan-200 leading-relaxed">
                    {selectedTogafPhase.hsmBinding}
                  </div>
                </div>

                <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Regulatory Alignment
                  </div>
                  <div className="text-xs font-mono text-emerald-300">
                    {selectedTogafPhase.compliance}
                  </div>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-800 flex flex-wrap gap-1.5">
                {TOGAF_ADM_PHASES.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSelectedTogafId(p.id)}
                    className={`px-2 py-1 rounded border text-[10px] font-mono cursor-pointer transition-colors ${
                      selectedTogafId === p.id
                        ? 'bg-cyan-500/15 border-cyan-500/60 text-cyan-200 font-bold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {p.code}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODE 2: ARCHIMATE 3.2 LAYERED ARCHITECTURE DIAGRAM                */}
      {/* ================================================================= */}
      {mode === 'archimate' && (
        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: 'ALL', label: 'All 4 Layers' },
                  { id: 'MOTIVATION', label: 'Motivation (Ph A)' },
                  { id: 'BUSINESS', label: 'Business (Ph B)' },
                  { id: 'APPLICATION', label: 'Application (Ph C)' },
                  { id: 'TECHNOLOGY', label: 'Technology / HSM-7 (Ph D)' },
                ] as Array<{ id: ArchiMateLayerFilter; label: string }>
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setLayerFilter(item.id)}
                  className={`px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold transition-colors cursor-pointer ${
                    layerFilter === item.id
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleDownloadArchiMateXml}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/45 text-[11px] font-mono font-semibold text-purple-200 cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Export ArchiMate 3.2 .XML</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  handleDownloadSvg(
                    archiSvgRef.current,
                    'aegiscore-oss-hsm-archimate-3.2.svg'
                  )
                }
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                <Download className="w-3 h-3 text-cyan-400" />
                <span>Download .SVG</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="xl:col-span-9 rounded-xl bg-slate-950 border border-slate-800 p-2 overflow-x-auto">
              <svg
                ref={archiSvgRef}
                data-theme-aware="true"
                viewBox="0 0 920 426"
                className="w-full min-w-[680px] h-auto"
                role="img"
                aria-label="Open Group ArchiMate 3.2 Architecture Diagram mapped to TOGAF 10 for Open-Source HSM (NetHSM / CrypTech) PKCS#11 Key Management"
              >
                <defs>
                  <marker
                    id="archiArrow"
                    markerWidth="8"
                    markerHeight="8"
                    refX="7"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M0,0 L7,3 L0,6 Z" fill="#64748b" />
                  </marker>
                </defs>

                <rect x="0" y="0" width="920" height="426" rx="10" fill="#020617" />

                {(
                  [
                    { layer: 'MOTIVATION', y: 24, h: 92 },
                    { layer: 'BUSINESS', y: 124, h: 90 },
                    { layer: 'APPLICATION', y: 222, h: 92 },
                    { layer: 'TECHNOLOGY', y: 322, h: 92 },
                  ] as Array<{ layer: Exclude<ArchiMateLayerFilter, 'ALL'>; y: number; h: number }>
                ).map((band) => {
                  const pal = getLayerPalette(band.layer);
                  const dimmed = layerFilter !== 'ALL' && layerFilter !== band.layer;
                  return (
                    <g key={band.layer} opacity={dimmed ? 0.22 : 1}>
                      <rect
                        x="14"
                        y={band.y}
                        width="892"
                        height={band.h}
                        rx="8"
                        fill="#0f172a"
                        stroke={pal.stroke}
                        strokeOpacity="0.32"
                        strokeWidth="1"
                      />
                      <text
                        x="26"
                        y={band.y + 16}
                        fill={pal.sub}
                        fontSize="9"
                        fontFamily="monospace"
                        fontWeight="bold"
                        letterSpacing="0.8"
                      >
                        {pal.bandLabel}
                      </text>
                    </g>
                  );
                })}

                {ARCHIMATE_EDGES.map((edge, idx) => {
                  const a = getElementCenter(edge.from);
                  const b = getElementCenter(edge.to);
                  return (
                    <line
                      key={idx}
                      x1={a.x}
                      y1={a.y}
                      x2={b.x}
                      y2={b.y}
                      stroke="#475569"
                      strokeWidth="1.2"
                      strokeDasharray={edge.dashed ? '4 3' : undefined}
                      markerEnd="url(#archiArrow)"
                      opacity={0.75}
                    />
                  );
                })}

                {ARCHIMATE_ELEMENTS.map((el) => {
                  const pal = getLayerPalette(el.layer);
                  const isSelected = selectedArchiId === el.id;
                  const dimmed = layerFilter !== 'ALL' && layerFilter !== el.layer;
                  return (
                    <g
                      key={el.id}
                      opacity={dimmed ? 0.25 : 1}
                      onClick={() => setSelectedArchiId(el.id)}
                      className="cursor-pointer"
                    >
                      <rect
                        x={el.x}
                        y={el.y}
                        width={el.w}
                        height={el.h}
                        rx={el.layer === 'MOTIVATION' ? 12 : 6}
                        fill={pal.fill}
                        stroke={isSelected ? '#ffffff' : pal.stroke}
                        strokeWidth={isSelected ? 2.2 : 1.3}
                      />
                      <text
                        x={el.x + 10}
                        y={el.y + 17}
                        fill={pal.sub}
                        fontSize="8.5"
                        fontFamily="monospace"
                      >
                        «{el.stereotype}» · {el.togafPhase}
                      </text>
                      <text
                        x={el.x + 10}
                        y={el.y + 36}
                        fill={pal.text}
                        fontSize="10.8"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {el.name}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="xl:col-span-3 rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 space-y-3 flex flex-col justify-between">
              <div className="space-y-2.5">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                  Selected ArchiMate 3.2 Element
                </div>
                <div>
                  <span className="text-[10px] font-mono text-cyan-300">
                    {selectedArchiElement.id} · {selectedArchiElement.togafPhase}
                  </span>
                  <h5 className="text-sm font-bold text-slate-100 mt-0.5">
                    {selectedArchiElement.name}
                  </h5>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {selectedArchiElement.description}
                </p>
                <div className="rounded-lg bg-slate-900 border border-slate-800 p-2.5 text-[11px] font-mono text-emerald-300">
                  {selectedArchiElement.relationSummary}
                </div>
              </div>

              <div className="pt-2 border-t border-slate-800 text-[10px] font-mono text-slate-400">
                Includes full TOGAF 10 ADM phase metadata in the Open Group ArchiMate 3.2 XML
                export.
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODE 3: LIVE REACTIVE VECTOR SVG HA CLUSTER & PKCS#11 DATAFLOW    */}
      {/* ================================================================= */}
      {mode === 'svg' && (
        <div className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-400">
              Live vector schematic synced with active Open-Source HSM (NetHSM / CrypTech) telemetry, ML-DSA-65 signing
              chains, and tamper zeroization sensors. Click any node to open the Cryptographic Proof
              Inspector.
            </span>
            <button
              type="button"
              onClick={() =>
                handleDownloadSvg(liveSvgRef.current, 'aegiscore-oss-hsm-live-topology.svg')
              }
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/45 text-[11px] font-mono font-semibold text-cyan-200 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download Live .SVG</span>
            </button>
          </div>

          <div className="rounded-xl bg-slate-950 border border-slate-800 p-2 overflow-x-auto">
            <svg
              ref={liveSvgRef}
              data-theme-aware="true"
              viewBox="0 0 920 356"
              className="w-full min-w-[680px] h-auto"
              role="img"
              aria-label="Live Interactive SVG Diagram of Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Cluster, ML-DSA-65 PKI, and Zeroization Telemetry"
            >
              <rect x="0" y="0" width="920" height="356" rx="10" fill="#020617" />

              <rect
                x="34"
                y="24"
                width="240"
                height="62"
                rx="8"
                fill="#0f172a"
                stroke="#a78bfa"
                strokeWidth="1.4"
              />
              <text x="48" y="46" fill="#c4b5fd" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                TOGAF PHASE B · ZERO-TRUST
              </text>
              <text x="48" y="64" fill="#f8fafc" fontSize="11.5" fontFamily="monospace" fontWeight="bold">
                ML-DSA-87 Root + 3-of-5 Shamir Quorum
              </text>
              <text x="48" y="78" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                FIPS 204 Chain · Dual Custody
              </text>

              <rect
                x="332"
                y="24"
                width="256"
                height="62"
                rx="8"
                fill="#083344"
                stroke="#22d3ee"
                strokeWidth="1.6"
              />
              <text x="346" y="46" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                TOGAF PHASE C · CRYPTOKI
              </text>
              <text x="346" y="64" fill="#ecfeff" fontSize="11.5" fontFamily="monospace" fontWeight="bold">
                PKCS#11 v3.0 Slot Router
              </text>
              <text x="346" y="78" fill="#a5f3fc" fontSize="9" fontFamily="monospace">
                ML-KEM · ML-DSA-65 · Zeroize
              </text>

              <rect
                x="646"
                y="24"
                width="240"
                height="62"
                rx="8"
                fill="#064e3b"
                stroke="#34d399"
                strokeWidth="1.4"
              />
              <text x="660" y="46" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                TOGAF PHASE G · ASSURANCE
              </text>
              <text x="660" y="64" fill="#ecfdf5" fontSize="11.5" fontFamily="monospace" fontWeight="bold">
                WORM Proof &amp; Zeroize Audit
              </text>
              <text x="660" y="78" fill="#a7f3d0" fontSize="9" fontFamily="monospace">
                NIST 800-88 · SHA-256 Sealed
              </text>

              <line
                x1="274"
                y1="55"
                x2="332"
                y2="55"
                stroke="#22d3ee"
                strokeWidth="2"
                className="packet-flow-stream"
              />
              <line
                x1="588"
                y1="55"
                x2="646"
                y2="55"
                stroke="#34d399"
                strokeWidth="2"
                className="packet-flow-stream"
              />

              <line
                x1="460"
                y1="86"
                x2="460"
                y2="146"
                stroke="#22d3ee"
                strokeWidth="2.2"
                className="packet-flow-stream-fast"
              />
              <line
                x1="128"
                y1="146"
                x2="792"
                y2="146"
                stroke="#0284c7"
                strokeWidth="2.5"
                className="packet-flow-stream"
              />
              <rect
                x="312"
                y="133"
                width="296"
                height="24"
                rx="12"
                fill="#0f172a"
                stroke="#38bdf8"
                strokeWidth="1.2"
              />
              <text
                x="460"
                y="149"
                textAnchor="middle"
                fill="#bae6fd"
                fontSize="9.5"
                fontFamily="monospace"
                fontWeight="bold"
              >
                NTLS MUTUAL-TLS HA + ML-DSA-65 MESH
              </text>

              {hsmNodes.slice(0, 4).map((node, idx) => {
                const cx = 128 + idx * 221;
                const isDrift = node.haState === 'NTLS_DRIFT';
                const isRot = node.haState === 'ROTATING';
                const isZero = node.haState === 'ZEROIZING';
                const stroke = isZero
                  ? '#f43f5e'
                  : isRot
                  ? '#22d3ee'
                  : isDrift
                  ? '#f59e0b'
                  : '#10b981';

                return (
                  <g
                    key={node.nodeId}
                    onClick={() => onInspectNode?.(node)}
                    className="cursor-pointer"
                  >
                    <line
                      x1={cx}
                      y1="146"
                      x2={cx}
                      y2="196"
                      stroke={stroke}
                      strokeWidth="2"
                      className={
                        isDrift ? 'packet-flow-stream-degraded' : 'packet-flow-stream-fast'
                      }
                    />

                    <rect
                      x={cx - 96}
                      y="196"
                      width="192"
                      height="136"
                      rx="10"
                      fill="#0f172a"
                      stroke={stroke}
                      strokeWidth="1.7"
                    />

                    <circle
                      cx={cx + 72}
                      cy="218"
                      r="9"
                      fill="none"
                      stroke={stroke}
                      strokeWidth="1.5"
                      className="svg-node-pulse-ring"
                    />
                    <circle cx={cx + 72} cy="218" r="5" fill={stroke} />

                    <text
                      x={cx - 84}
                      y="218"
                      fill="#22d3ee"
                      fontSize="10"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {node.nodeId}
                    </text>
                    <text
                      x={cx - 84}
                      y="236"
                      fill="#f8fafc"
                      fontSize="10.5"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {node.location.split(' · ')[0]}
                    </text>
                    <text x={cx - 84} y="253" fill="#94a3b8" fontSize="8.8" fontFamily="monospace">
                      Slot {node.slotId} · ML-DSA-65 OK
                    </text>
                    <text x={cx - 84} y="271" fill="#e2e8f0" fontSize="9.2" fontFamily="monospace">
                      {node.activeKeyLabel.slice(0, 22)}
                    </text>
                    <text
                      x={cx - 84}
                      y="290"
                      fill={isZero ? '#fda4af' : isDrift ? '#fbbf24' : '#34d399'}
                      fontSize="9.5"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {isZero
                        ? 'ZEROIZING SLOT...'
                        : isRot
                        ? 'ROTATING KEY...'
                        : isDrift
                        ? 'NTLS DRIFT · WARN'
                        : `SYNCED · ${node.wrapLatencyMs.toFixed(2)}ms`}
                    </text>
                    <text x={cx - 84} y="314" fill="#64748b" fontSize="8.5" fontFamily="monospace">
                      Inspect ML-DSA &amp; Zeroize →
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* MODE 4: GENUINE GIF89a-POWERED ANIMATED ARCHITECTURE CINEMA       */}
      {/* ================================================================= */}
      {mode === 'gif' && (
        <div className="p-4 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {(
                [
                  { id: 'ml_dsa_zeroization', label: 'ML-DSA-65 + Zeroization' },
                  { id: 'rotation_ceremony', label: 'Key Rotation Ceremony' },
                  { id: 'ntls_resync', label: 'NTLS HA Re-Sync & PED' },
                  { id: 'sovereign_eu_mesh', label: 'TOGAF EU Multi-DC' },
                ] as Array<{ id: GifScenario; label: string }>
              ).map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setGifScenario(s.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer ${
                    gifScenario === s.id
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Play className="w-3 h-3" />
                  <span>{s.label}</span>
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={gifFps}
                onChange={(e) => setGifFps(Number(e.target.value))}
                aria-label="Animated GIF playback frame rate"
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value={8}>8 FPS (Smooth Audit)</option>
                <option value={10}>10 FPS (Standard)</option>
                <option value={14}>14 FPS (High Tempo)</option>
              </select>

              <button
                type="button"
                onClick={regenerateGif}
                disabled={isEncodingGif}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isEncodingGif ? 'animate-spin' : ''}`} />
                <span>Re-Render GIF</span>
              </button>

              <button
                type="button"
                onClick={handleDownloadGif}
                disabled={!gifUrl || isEncodingGif}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-xs font-mono font-semibold text-emerald-200 cursor-pointer disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                <span className="tabular-nums">
                  Download .GIF {gifSizeKb > 0 ? `(${gifSizeKb} KB)` : ''}
                </span>
              </button>
            </div>
          </div>

          <div className="rounded-xl bg-slate-950 border border-slate-800 p-3 flex flex-col items-center justify-center min-h-[260px]">
            {isEncodingGif || !gifUrl ? (
              <div className="flex items-center gap-2 text-xs font-mono text-cyan-300 py-14">
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Encoding 24-frame animated GIF89a from live Open-Source HSM (NetHSM / CrypTech) state...</span>
              </div>
            ) : (
              <div className="w-full flex flex-col items-center gap-2">
                <img
                  src={gifUrl}
                  alt={`Animated GIF89a diagram showing ${gifScenario} across European Open-Source HSM (Nitrokey NetHSM / CrypTech) HA cluster`}
                  referrerPolicy="no-referrer"
                  className="w-full max-w-[780px] rounded-lg border border-slate-800 shadow-lg"
                />
                <div className="flex flex-wrap items-center justify-between gap-2 w-full max-w-[780px] text-[10px] font-mono text-slate-400">
                  <span className="inline-flex items-center gap-1.5 text-emerald-300">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Native GIF89a binary · 640×340 · 24 frames · {gifFps} FPS · Infinite Loop
                  </span>
                  <span className="tabular-nums">
                    Live HSM-7 Telemetry Bound · {gifSizeKb} KB
                  </span>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
