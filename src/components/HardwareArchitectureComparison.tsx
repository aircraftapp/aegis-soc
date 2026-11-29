import React, { useMemo, useState } from 'react';
import {
  Cpu,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Zap,
  Lock,
  CheckCircle2,
  Moon,
  Gauge,
  Radio,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';

interface HardwareArchitectureSpec {
  id: string;
  platformName: string;
  shortLabel: string;
  architectureFamily: 'RISC-V' | 'NVIDIA' | 'ARM' | 'x86_LEGACY';
  siliconModel: string;
  isaAndRootOfTrust: string;
  topsPerWatt: number;
  heavyInferenceTopsPerWatt: number;
  tdpWatts: number;
  heavyInferenceWatts: number;
  joulesPerMillionPackets: number;
  inlineThroughputGbps: number;
  pqcAcceleration: string;
  rtlAuditability:
    | '100% Open ISA & Auditable RTL'
    | 'Partial Open Core · Proprietary Blobs'
    | 'Closed Silicon · Proprietary Firmware';
  cloudActExposure:
    | 'None (EU Sovereign Open ISA)'
    | 'High (U.S. Proprietary SDK / Firmware)'
    | 'Moderate (Licensed ISA + Vendor Blobs)';
  secNumCloudReadiness: 'QUALIFICATION_READY' | 'CONDITIONAL' | 'NON_COMPLIANT';
  secNumCloudScorePct: number;
  secNumCloudRationale: string;
  bestUseCase: string;
}

const HARDWARE_ARCHITECTURES: HardwareArchitectureSpec[] = [
  {
    id: 'riscv-sovereign-edge',
    platformName: 'AegisCore RISC-V Sovereign Firewall',
    shortLabel: 'RISC-V Sovereign',
    architectureFamily: 'RISC-V',
    siliconModel: 'RV64GC + RVV 1.0 Vector + OpenTitan RoT (64-Core)',
    isaAndRootOfTrust: 'Open RISC-V ISA · OpenTitan / Caliptra Open Silicon RoT',
    topsPerWatt: 6.4,
    heavyInferenceTopsPerWatt: 6.1,
    tdpWatts: 38,
    heavyInferenceWatts: 46,
    joulesPerMillionPackets: 0.42,
    inlineThroughputGbps: 100,
    pqcAcceleration: 'Hardware ML-KEM-1024 & ML-DSA-65 Vector ISA',
    rtlAuditability: '100% Open ISA & Auditable RTL',
    cloudActExposure: 'None (EU Sovereign Open ISA)',
    secNumCloudReadiness: 'QUALIFICATION_READY',
    secNumCloudScorePct: 98,
    secNumCloudRationale:
      'Zero closed management engines (no Intel ME / AMD PSP / CUDA blobs); deterministic OpenBSD PF + Linux eBPF-XDP + Suricata OT DPI meets ANSSI SecNumCloud 3.2 §12.4 & §19.6.',
    bestUseCase: 'SecNumCloud Border, Sovereign EU Datacenter & Zero-Trust WireGuard Gateways',
  },
  {
    id: 'riscv-ot-substation',
    platformName: 'RISC-V Industrial OT / IoT Micro-Firewall',
    shortLabel: 'RISC-V OT/IoT',
    architectureFamily: 'RISC-V',
    siliconModel: 'RV64IMAC + RVV 1.0 + Caliptra TPM 2.0 (Fanless DIN)',
    isaAndRootOfTrust: 'Open RISC-V ISA · Hardware Write-Protected SPI + PCR4',
    topsPerWatt: 7.2,
    heavyInferenceTopsPerWatt: 6.9,
    tdpWatts: 12,
    heavyInferenceWatts: 15,
    joulesPerMillionPackets: 0.28,
    inlineThroughputGbps: 25,
    pqcAcceleration: 'Inline Kyber/ML-KEM + ChaCha20-Poly1305 Offload',
    rtlAuditability: '100% Open ISA & Auditable RTL',
    cloudActExposure: 'None (EU Sovereign Open ISA)',
    secNumCloudReadiness: 'QUALIFICATION_READY',
    secNumCloudScorePct: 99,
    secNumCloudRationale:
      'Direct open-source replacement for closed proprietary OT firewalls; auditable boot chain for rail, maritime, energy, IoMT medical & blood-bank enclaves.',
    bestUseCase: 'OT/ICS Substations, IoT/IoMT Gateways, Maritime Bridges & Air-Gapped Enclaves',
  },
  {
    id: 'nvidia-bluefield3-dpu',
    platformName: 'NVIDIA BlueField-3 DPU Firewall Appliance',
    shortLabel: 'NVIDIA BF-3',
    architectureFamily: 'NVIDIA',
    siliconModel: '16x ARM Cortex-A78AE + ConnectX-7 ASIC (400GbE)',
    isaAndRootOfTrust: 'ARMv8.2-A · Closed NVIDIA DOCA & NIC Firmware Blobs',
    topsPerWatt: 2.8,
    heavyInferenceTopsPerWatt: 2.2,
    tdpWatts: 150,
    heavyInferenceWatts: 195,
    joulesPerMillionPackets: 1.35,
    inlineThroughputGbps: 400,
    pqcAcceleration: 'AES-GCM / IPsec Line-Rate (Software ML-KEM on ARM)',
    rtlAuditability: 'Closed Silicon · Proprietary Firmware',
    cloudActExposure: 'High (U.S. Proprietary SDK / Firmware)',
    secNumCloudReadiness: 'CONDITIONAL',
    secNumCloudScorePct: 58,
    secNumCloudRationale:
      'Strong raw packet switching, but closed DOCA firmware signing authority and U.S. vendor supply chain control trigger SecNumCloud 3.2 extra-EU dependency scrutiny.',
    bestUseCase: 'High-Density Non-Sovereign Hyperscale Cloud Telemetry Offload',
  },
  {
    id: 'nvidia-orin-ai-fw',
    platformName: 'NVIDIA Jetson AGX Orin / L40S AI Inspection Node',
    shortLabel: 'NVIDIA Orin/GPU',
    architectureFamily: 'NVIDIA',
    siliconModel: 'ARM Cortex-A78AE + Ampere/Ada Tensor Cores (CUDA)',
    isaAndRootOfTrust: 'ARM + Proprietary CUDA / TensorRT Binary Runtime',
    topsPerWatt: 4.5,
    heavyInferenceTopsPerWatt: 3.4,
    tdpWatts: 60,
    heavyInferenceWatts: 118,
    joulesPerMillionPackets: 1.12,
    inlineThroughputGbps: 40,
    pqcAcceleration: 'Software OpenSSL OQS (High GPU Idle Draw)',
    rtlAuditability: 'Closed Silicon · Proprietary Firmware',
    cloudActExposure: 'High (U.S. Proprietary SDK / Firmware)',
    secNumCloudReadiness: 'CONDITIONAL',
    secNumCloudScorePct: 52,
    secNumCloudRationale:
      'High dense matrix throughput for deep neural models, but opaque binary GPU microcode and CUDA runtime lock-in prevent full SecNumCloud RTL & binary source inspection.',
    bestUseCase: 'Dedicated Offline Deep Learning Training & GPU-Heavy Malware Sandboxing',
  },
  {
    id: 'arm-neoverse-appliance',
    platformName: 'Traditional ARM64 Firewall (Neoverse N2 + Broadcom)',
    shortLabel: 'ARM64 Neoverse',
    architectureFamily: 'ARM',
    siliconModel: 'ARM Neoverse N2 (32-Core) + Broadcom StrataGX Switch',
    isaAndRootOfTrust: 'Licensed ARMv9 · Proprietary Switch SDK & UEFI Blobs',
    topsPerWatt: 3.6,
    heavyInferenceTopsPerWatt: 2.7,
    tdpWatts: 95,
    heavyInferenceWatts: 132,
    joulesPerMillionPackets: 0.94,
    inlineThroughputGbps: 100,
    pqcAcceleration: 'ARMv9 Crypto Extensions (Software ML-KEM)',
    rtlAuditability: 'Partial Open Core · Proprietary Blobs',
    cloudActExposure: 'Moderate (Licensed ISA + Vendor Blobs)',
    secNumCloudReadiness: 'CONDITIONAL',
    secNumCloudScorePct: 74,
    secNumCloudRationale:
      'Good general-purpose efficiency, but binary Broadcom switch drivers and closed Trusted Firmware-A vendor modules require compensatory ANSSI risk waivers.',
    bestUseCase: 'General Enterprise Cloud-Native Firewalls & Mid-Tier ZTNA Gateways',
  },
  {
    id: 'x86-proprietary-legacy',
    platformName: 'Legacy x86_64 + Proprietary ASIC Appliance',
    shortLabel: 'Legacy x86_64',
    architectureFamily: 'x86_LEGACY',
    siliconModel: 'x86_64 Server CPU (Intel ME) + Closed P4/NP ASIC',
    isaAndRootOfTrust: 'Closed x86 Microcode · Closed Management Engine (ME)',
    topsPerWatt: 1.4,
    heavyInferenceTopsPerWatt: 0.9,
    tdpWatts: 240,
    heavyInferenceWatts: 345,
    joulesPerMillionPackets: 2.86,
    inlineThroughputGbps: 80,
    pqcAcceleration: 'AVX-512 Software Emulation (High Thermal Cost)',
    rtlAuditability: 'Closed Silicon · Proprietary Firmware',
    cloudActExposure: 'High (U.S. Proprietary SDK / Firmware)',
    secNumCloudReadiness: 'NON_COMPLIANT',
    secNumCloudScorePct: 36,
    secNumCloudRationale:
      'Opaque Ring -3 Management Engine, high wattage per Gbps, and discontinued proprietary switch ASICs fail sovereign auditability and EU green datacenter targets.',
    bestUseCase: 'Legacy Migration Candidate — Scheduled for RISC-V / OpenBSD PF Replacement',
  },
];

interface ProtectedEdgeTechSpec {
  id: string;
  domain: string;
  protocolsAndDevices: string;
  siliconStack: string;
  powerEnvelope: string;
  threatsMitigated: string;
}

const PROTECTED_IOT_AND_ADJACENT_TECHNOLOGIES: ProtectedEdgeTechSpec[] = [
  {
    id: 'iiot-factory',
    domain: 'Industrial IoT (IIoT) & Smart Manufacturing',
    protocolsAndDevices: 'MQTT, CoAP, OPC-UA, LoRaWAN, Modbus TCP, PLC/RTU Edge Gateways',
    siliconStack: 'RISC-V Fanless DIN + OpenBSD PF + Suricata OT DPI',
    powerEnvelope: '12–15 W (No Moving Fans)',
    threatsMitigated: 'Rogue PLC coil writes, unsigned OTA firmware implants, lateral botnets',
  },
  {
    id: 'iomt-healthcare',
    domain: 'Medical IoT (IoMT) & Blood-Bank Cold-Chain',
    protocolsAndDevices: 'HL7/FHIR, DICOM, Infusion Pumps, Cryo-Storage Sensors, Telemetry Bridges',
    siliconStack: 'RISC-V + OpenTitan RoT + WireGuard PQC (ML-KEM-1024)',
    powerEnvelope: '10–14 W (Zero-Downtime HA)',
    threatsMitigated: 'Ransomware clinical isolation, cold-chain sensor spoofing, HNDL PHI theft',
  },
  {
    id: 'energy-der-grid',
    domain: 'Smart Grid, Renewables & Substation DERs',
    protocolsAndDevices: 'IEC 61850, DNP3, IEC 60870-5-104, EV Chargers, Solar Inverter Controllers',
    siliconStack: 'RISC-V RVV 1.0 + Zeek ICSNPP + Caliptra TPM 2.0',
    powerEnvelope: '15–22 W (Extended Temp)',
    threatsMitigated: 'Substation breaker hijack, supply-chain SPI flash bootkits, grid desync',
  },
  {
    id: 'maritime-avionics',
    domain: 'Maritime Vessels, Ports & Avionics / SATCOM',
    protocolsAndDevices: 'NMEA 2000, AIS/ECDIS, VSAT/LEO SATCOM, ARINC 429, Ground Radar Links',
    siliconStack: 'RISC-V Sovereign Edge + OpenBSD PF + Deterministic VLAN 999',
    powerEnvelope: '18–38 W (Shock-Rated)',
    threatsMitigated: 'AIS/GNSS telemetry tampering, satellite uplink hijack, rogue port cranes',
  },
  {
    id: 'rail-v2x-mobility',
    domain: 'Rail Signaling (ETCS) & Connected V2X Mobility',
    protocolsAndDevices: 'ETCS/ERTMS Eurobalise, CAN-FD, V2X Roadside Units, Autonomous Fleet Lidar',
    siliconStack: 'RISC-V Real-Time Core + Linux eBPF-XDP + IMA Appraisal',
    powerEnvelope: '14–25 W (Sub-ms Jitter)',
    threatsMitigated: 'Signaling packet injection, wayside radio spoofing, OTA ECU tampering',
  },
  {
    id: 'private-5g-smart-building',
    domain: 'Private 5G Edge, Matter/Zigbee & Building OT',
    protocolsAndDevices: '5G MEC UPF, BACnet/KNX, Matter, Zigbee/Thread, IP Cameras & Biometric Access',
    siliconStack: 'RISC-V 64-Core + Linux nftables + CrowdSec/AegisEDR LSM',
    powerEnvelope: '28–38 W (100GbE Ready)',
    threatsMitigated: 'Camera/NVR zero-day botnets, HVAC/access-control pivot, Shadow IoT sprawl',
  },
];

type WorkloadProfile = 'inline_dpi' | 'pqc_border' | 'ot_substation';

const WORKLOAD_MULTIPLIERS: Record<
  WorkloadProfile,
  { label: string; nodeCount: number; hoursPerYear: number; description: string }
> = {
  inline_dpi: {
    label: 'Inline AI DPI & XDR Fleet (24 Nodes)',
    nodeCount: 24,
    hoursPerYear: 8760,
    description:
      'Continuous encrypted TLS 1.3 + ML-KEM behavioral anomaly scoring across datacenter edges.',
  },
  pqc_border: {
    label: 'Sovereign 100GbE PQC Border (12 Nodes)',
    nodeCount: 12,
    hoursPerYear: 8760,
    description:
      'Post-quantum WireGuard + OpenBSD PF border peering under ANSSI SecNumCloud 3.2.',
  },
  ot_substation: {
    label: 'Critical OT / IoT / Rail Substations (40 Nodes)',
    nodeCount: 40,
    hoursPerYear: 8760,
    description:
      'Fanless industrial Modbus/IEC-61850/MQTT deep inspection replacing legacy closed OT boxes.',
  },
};

export const HardwareArchitectureComparison: React.FC = () => {
  const [familyFilter, setFamilyFilter] = useState<
    'ALL' | 'RISC-V' | 'NVIDIA' | 'ARM' | 'x86_LEGACY'
  >('ALL');
  const [workload, setWorkload] = useState<WorkloadProfile>('inline_dpi');
  const [powerEfficiencyDarkMode, setPowerEfficiencyDarkMode] = useState<boolean>(false);
  const [aiInferenceLoadPct, setAiInferenceLoadPct] = useState<number>(92);

  const filteredSpecs = useMemo(
    () =>
      familyFilter === 'ALL'
        ? HARDWARE_ARCHITECTURES
        : HARDWARE_ARCHITECTURES.filter((item) => item.architectureFamily === familyFilter),
    [familyFilter]
  );

  const loadFactor = aiInferenceLoadPct / 100;

  const computeEffectiveMetrics = (spec: HardwareArchitectureSpec) => {
    if (!powerEfficiencyDarkMode) {
      return {
        topsPerWatt: spec.topsPerWatt,
        watts: spec.tdpWatts,
      };
    }
    const deltaTops = spec.topsPerWatt - spec.heavyInferenceTopsPerWatt;
    const effectiveTops = Number(
      Math.max(0.5, spec.topsPerWatt - deltaTops * loadFactor).toFixed(2)
    );
    const effectiveWatts = Math.round(
      spec.tdpWatts + (spec.heavyInferenceWatts - spec.tdpWatts) * loadFactor
    );
    return {
      topsPerWatt: effectiveTops,
      watts: effectiveWatts,
    };
  };

  const maxTopsPerWatt = useMemo(
    () =>
      Math.max(
        ...HARDWARE_ARCHITECTURES.map((a) => computeEffectiveMetrics(a).topsPerWatt)
      ),
    [powerEfficiencyDarkMode, aiInferenceLoadPct]
  );

  const workloadComparison = useMemo(() => {
    const profile = WORKLOAD_MULTIPLIERS[workload];
    const riscvNode =
      workload === 'ot_substation' ? HARDWARE_ARCHITECTURES[1] : HARDWARE_ARCHITECTURES[0];
    const nvidiaNode =
      workload === 'inline_dpi' ? HARDWARE_ARCHITECTURES[3] : HARDWARE_ARCHITECTURES[2];
    const armNode = HARDWARE_ARCHITECTURES[4];
    const x86Node = HARDWARE_ARCHITECTURES[5];

    const riscvEff = computeEffectiveMetrics(riscvNode);
    const nvidiaEff = computeEffectiveMetrics(nvidiaNode);
    const armEff = computeEffectiveMetrics(armNode);
    const x86Eff = computeEffectiveMetrics(x86Node);

    const annualKwh = (watts: number) =>
      Math.round((watts * profile.nodeCount * profile.hoursPerYear) / 1000);

    const riscvKwh = annualKwh(riscvEff.watts);
    const nvidiaKwh = annualKwh(nvidiaEff.watts);
    const armKwh = annualKwh(armEff.watts);
    const x86Kwh = annualKwh(x86Eff.watts);

    const kwhSavedVsNvidia = Math.max(0, nvidiaKwh - riscvKwh);
    const kwhSavedVsX86 = Math.max(0, x86Kwh - riscvKwh);
    const efficiencyGainVsArmPct = Math.round(
      ((riscvEff.topsPerWatt - armEff.topsPerWatt) / armEff.topsPerWatt) * 100
    );
    const efficiencyMultiplierVsX86 = Number(
      (riscvEff.topsPerWatt / x86Eff.topsPerWatt).toFixed(1)
    );

    return {
      profile,
      riscvNode,
      nvidiaNode,
      armNode,
      x86Node,
      riscvEff,
      nvidiaEff,
      armEff,
      x86Eff,
      riscvKwh,
      nvidiaKwh,
      armKwh,
      x86Kwh,
      kwhSavedVsNvidia,
      kwhSavedVsX86,
      efficiencyGainVsArmPct,
      efficiencyMultiplierVsX86,
    };
  }, [workload, powerEfficiencyDarkMode, aiInferenceLoadPct]);

  const inferencePowerChartData = useMemo(
    () =>
      HARDWARE_ARCHITECTURES.map((spec) => {
        const eff = computeEffectiveMetrics(spec);
        return {
          name: spec.shortLabel,
          'TOPS/Watt': eff.topsPerWatt,
          'Power Draw (W)': eff.watts,
        };
      }),
    [powerEfficiencyDarkMode, aiInferenceLoadPct]
  );

  return (
    <section
      className={`rounded-xl p-5 space-y-5 border transition-colors ${
        powerEfficiencyDarkMode
          ? 'bg-black border-cyan-500/40'
          : 'bg-slate-900 border-slate-800'
      }`}
    >
      {/* Header + Power-to-Performance Efficiency Toggle */}
      <div
        className={`flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-4 border-b ${
          powerEfficiencyDarkMode ? 'border-slate-800/90' : 'border-slate-800'
        }`}
      >
        <div className="space-y-0.5">
          <div className="text-[11px] font-mono text-slate-400">
            Open-ISA Silicon Sovereignty · TOPS/Watt Energy Efficiency · ANSSI SecNumCloud 3.2 Readiness · IoT / OT Protection
          </div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Cpu className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>
              Hardware Architecture — RISC-V Sovereign Firewalls vs. NVIDIA, ARM &amp; x86
            </span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Compares open-source RISC-V firewall platforms (RVV 1.0 + OpenTitan RoT) against traditional NVIDIA DPU/GPU, ARM64, and x86 appliances on TOPS/Watt efficiency, heavy AI inference wattage, IoT/OT coverage, and SecNumCloud certification readiness.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {/* Power-to-Performance Efficiency Dark Mode Toggle */}
          <button
            type="button"
            role="switch"
            aria-checked={powerEfficiencyDarkMode}
            onClick={() => setPowerEfficiencyDarkMode((prev) => !prev)}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border text-xs font-mono font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              powerEfficiencyDarkMode
                ? 'bg-cyan-400 text-slate-950 border-cyan-300'
                : 'bg-slate-950 text-slate-200 border-slate-700 hover:border-cyan-500/60'
            }`}
          >
            <Moon className="w-3.5 h-3.5 shrink-0" />
            <span>
              Power-to-Performance Efficiency: {powerEfficiencyDarkMode ? 'ON' : 'OFF'}
            </span>
          </button>

          <select
            aria-label="Deployment workload model"
            value={workload}
            onChange={(e) => setWorkload(e.target.value as WorkloadProfile)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            {Object.entries(WORKLOAD_MULTIPLIERS).map(([key, spec]) => (
              <option key={key} value={key}>
                {spec.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Simulated Dark Mode Heavy AI Inference Power Consumption Telemetry View */}
      {powerEfficiencyDarkMode && (
        <div className="p-4 rounded-xl bg-slate-950/90 border border-cyan-500/35 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div className="space-y-0.5">
              <div className="text-xs font-bold text-cyan-300 flex items-center gap-2">
                <Gauge className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>
                  Dark Mode Power Consumption Simulation — Heavy AI Inference &amp; Encrypted DPI Load
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Models sustained thermal power draw (Watts) and effective TOPS/Watt under concurrent behavioral ML anomaly inference, Suricata OT/IoT DPI, and ML-KEM-1024 WireGuard tunnels.
              </p>
            </div>

            <div className="flex items-center gap-3 shrink-0 font-mono text-xs">
              <label htmlFor="ai-load-slider" className="text-slate-400 whitespace-nowrap">
                AI Inference Load:
              </label>
              <input
                id="ai-load-slider"
                type="range"
                min={50}
                max={100}
                step={5}
                value={aiInferenceLoadPct}
                onChange={(e) => setAiInferenceLoadPct(Number(e.target.value))}
                className="w-28 accent-cyan-400 cursor-pointer"
              />
              <span className="text-cyan-300 font-bold tabular-nums w-10 text-right">
                {aiInferenceLoadPct}%
              </span>
            </div>
          </div>

          {/* Heavy-Load Delta Strip */}
          <div className="grid grid-cols-1 md:grid-cols-3 border border-slate-800 rounded-lg bg-black divide-y md:divide-y-0 md:divide-x divide-slate-800 font-mono">
            <div className="p-3.5">
              <div className="text-[11px] text-slate-400">RISC-V vs. ARM64 Under {aiInferenceLoadPct}% AI Load</div>
              <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
                +{workloadComparison.efficiencyGainVsArmPct}% TOPS/Watt
              </div>
              <div className="text-[10px] text-slate-400">
                {workloadComparison.riscvEff.topsPerWatt} vs {workloadComparison.armEff.topsPerWatt} TOPS/W · {workloadComparison.riscvEff.watts}W vs {workloadComparison.armEff.watts}W
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[11px] text-slate-400">RISC-V vs. Legacy x86_64 Under {aiInferenceLoadPct}% Load</div>
              <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
                {workloadComparison.efficiencyMultiplierVsX86}x Efficiency Ratio
              </div>
              <div className="text-[10px] text-slate-400">
                Saves {workloadComparison.kwhSavedVsX86.toLocaleString()} kWh/yr ({workloadComparison.x86Eff.watts}W x86 peak)
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[11px] text-slate-400">Energy per 1M Inspected Packets</div>
              <div className="text-lg font-bold text-emerald-300 tabular-nums mt-0.5">
                {workloadComparison.riscvNode.joulesPerMillionPackets} J / 1M pkts
              </div>
              <div className="text-[10px] text-slate-400">
                vs {workloadComparison.armNode.joulesPerMillionPackets} J (ARM64) · {workloadComparison.x86Node.joulesPerMillionPackets} J (x86_64)
              </div>
            </div>
          </div>

          {/* Comparative Recharts Power-to-Performance Chart */}
          <div className="w-full h-[230px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={inferencePowerChartData}
                margin={{ top: 10, right: 16, left: -8, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis
                  dataKey="name"
                  stroke="#64748b"
                  tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                  tickLine={false}
                />
                <YAxis
                  yAxisId="left"
                  stroke="#64748b"
                  tick={{ fill: '#34d399', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                  tickLine={false}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  stroke="#64748b"
                  tick={{ fill: '#f59e0b', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    fontFamily: 'JetBrains Mono, monospace',
                    color: '#e2e8f0',
                  }}
                />
                <Legend
                  wrapperStyle={{
                    fontSize: '11px',
                    fontFamily: 'JetBrains Mono, monospace',
                  }}
                />
                <Bar
                  yAxisId="left"
                  dataKey="TOPS/Watt"
                  fill="#10b981"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={28}
                />
                <Bar
                  yAxisId="right"
                  dataKey="Power Draw (W)"
                  fill="#f59e0b"
                  radius={[4, 4, 0, 0]}
                  maxBarSize={28}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Fleet Efficiency & Sovereignty Comparison KPI Strip */}
      <div
        className={`grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-800 ${
          powerEfficiencyDarkMode ? 'bg-black' : 'bg-slate-950'
        }`}
      >
        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">
            RISC-V Efficiency {powerEfficiencyDarkMode ? `(${aiInferenceLoadPct}% AI Load)` : '(Nominal)'}
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 mt-0.5">
            {workloadComparison.riscvEff.topsPerWatt.toFixed(1)} TOPS/W
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            +{workloadComparison.efficiencyGainVsArmPct}% vs ARM64 · {workloadComparison.efficiencyMultiplierVsX86}x vs x86
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Annual Power Saved vs. NVIDIA</div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-300 mt-0.5">
            {workloadComparison.kwhSavedVsNvidia.toLocaleString()} kWh/yr
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            RISC-V {workloadComparison.riscvKwh.toLocaleString()} vs NVIDIA {workloadComparison.nvidiaKwh.toLocaleString()} kWh
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">SecNumCloud 3.2 Readiness</div>
          <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 mt-0.5">
            {workloadComparison.riscvNode.secNumCloudScorePct}% Ready
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            Open RTL · Zero closed ME / CUDA blobs
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">ARM64 Baseline Comparison</div>
          <div className="text-xl font-bold font-mono tabular-nums text-amber-300 mt-0.5">
            {workloadComparison.armEff.topsPerWatt.toFixed(1)} TOPS/W
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {workloadComparison.armNode.secNumCloudScorePct}% SecNumCloud · {workloadComparison.armEff.watts} W draw
          </div>
        </div>
      </div>

      {/* Architecture Family Filter Tabs */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          {(
            [
              { id: 'ALL', label: `All Architectures (${HARDWARE_ARCHITECTURES.length})` },
              { id: 'RISC-V', label: 'RISC-V Sovereign' },
              { id: 'NVIDIA', label: 'NVIDIA DPU / GPU' },
              { id: 'ARM', label: 'ARM64' },
              { id: 'x86_LEGACY', label: 'Legacy x86' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFamilyFilter(tab.id)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                familyFilter === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="text-[11px] text-slate-400">
          {workloadComparison.profile.description}
        </div>
      </div>

      {/* Hardware Architecture Comparison Table */}
      <div
        className={`overflow-x-auto border border-slate-800 rounded-lg ${
          powerEfficiencyDarkMode ? 'bg-black' : 'bg-slate-950'
        }`}
      >
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <th className="py-2.5 px-3.5">Firewall Hardware Platform &amp; ISA</th>
              <th className="py-2.5 px-3.5">
                Energy Efficiency ({powerEfficiencyDarkMode ? `AI Load ${aiInferenceLoadPct}%` : 'TOPS/Watt'})
              </th>
              <th className="py-2.5 px-3.5">Inline Throughput &amp; PQC</th>
              <th className="py-2.5 px-3.5">RTL Auditability &amp; Sovereignty</th>
              <th className="py-2.5 px-3.5">SecNumCloud 3.2 Readiness</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filteredSpecs.map((spec) => {
              const eff = computeEffectiveMetrics(spec);
              const barWidthPct = Math.round((eff.topsPerWatt / maxTopsPerWatt) * 100);
              const isRiscV = spec.architectureFamily === 'RISC-V';

              return (
                <tr
                  key={spec.id}
                  className={`transition-colors ${
                    isRiscV ? 'bg-emerald-950/15 hover:bg-emerald-950/25' : 'hover:bg-slate-900/60'
                  }`}
                >
                  <td className="py-3.5 px-3.5 min-w-[240px]">
                    <div className="font-semibold text-slate-100">{spec.platformName}</div>
                    <div className="text-[11px] font-mono text-cyan-300 mt-0.5">
                      {spec.siliconModel}
                    </div>
                    <div className="text-[10px] text-slate-400 mt-0.5">
                      {spec.isaAndRootOfTrust}
                    </div>
                  </td>

                  <td className="py-3.5 px-3.5 font-mono tabular-nums min-w-[185px]">
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`font-bold ${
                          eff.topsPerWatt >= 5.5
                            ? 'text-emerald-400'
                            : eff.topsPerWatt >= 3.0
                              ? 'text-cyan-300'
                              : 'text-amber-300'
                        }`}
                      >
                        {eff.topsPerWatt.toFixed(1)} TOPS/W
                      </span>
                      <span className="text-[10px] text-slate-400">{eff.watts} W</span>
                    </div>
                    <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden mt-1.5">
                      <div
                        className={
                          eff.topsPerWatt >= 5.5
                            ? 'h-full bg-emerald-400'
                            : eff.topsPerWatt >= 3.0
                              ? 'h-full bg-cyan-400'
                              : 'h-full bg-amber-400'
                        }
                        style={{ width: `${barWidthPct}%` }}
                      />
                    </div>
                    <div className="text-[10px] text-slate-500 mt-1 flex items-center gap-1">
                      <Zap className="w-3 h-3 text-slate-500 shrink-0" />
                      <span>
                        {(spec.inlineThroughputGbps / eff.watts).toFixed(2)} Gbps/W · {spec.joulesPerMillionPackets} J/1M pkts
                      </span>
                    </div>
                  </td>

                  <td className="py-3.5 px-3.5 font-mono tabular-nums min-w-[190px]">
                    <div className="text-slate-100 font-semibold">
                      {spec.inlineThroughputGbps} Gbps Line Rate
                    </div>
                    <div className="text-[10px] text-slate-400 font-sans mt-0.5 leading-snug">
                      {spec.pqcAcceleration}
                    </div>
                  </td>

                  <td className="py-3.5 px-3.5 min-w-[210px]">
                    <div className="text-[11px] font-medium text-slate-200 flex items-center gap-1.5">
                      <Lock
                        className={`w-3.5 h-3.5 shrink-0 ${
                          isRiscV ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      />
                      <span>{spec.rtlAuditability}</span>
                    </div>
                    <div
                      className={`text-[10px] font-mono mt-1 ${
                        spec.cloudActExposure.startsWith('None')
                          ? 'text-emerald-400'
                          : spec.cloudActExposure.startsWith('Moderate')
                            ? 'text-amber-300'
                            : 'text-rose-400'
                      }`}
                    >
                      CLOUD Act: {spec.cloudActExposure}
                    </div>
                  </td>

                  <td className="py-3.5 px-3.5 min-w-[250px]">
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      {spec.secNumCloudReadiness === 'QUALIFICATION_READY' && (
                        <span className="inline-flex items-center gap-1.5 text-emerald-400 font-bold">
                          <ShieldCheck className="w-4 h-4 shrink-0" />
                          <span>Qualification Ready</span>
                        </span>
                      )}
                      {spec.secNumCloudReadiness === 'CONDITIONAL' && (
                        <span className="inline-flex items-center gap-1.5 text-amber-300 font-semibold">
                          <AlertTriangle className="w-4 h-4 shrink-0" />
                          <span>Conditional (Blobs)</span>
                        </span>
                      )}
                      {spec.secNumCloudReadiness === 'NON_COMPLIANT' && (
                        <span className="inline-flex items-center gap-1.5 text-rose-400 font-bold">
                          <ShieldAlert className="w-4 h-4 shrink-0" />
                          <span>Non-Compliant</span>
                        </span>
                      )}
                      <span className="tabular-nums text-slate-200 font-semibold">
                        {spec.secNumCloudScorePct}%
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                      {spec.secNumCloudRationale}
                    </p>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Protected IoT, Medical IoMT, OT/ICS, Maritime, Rail & Edge Technologies Matrix */}
      <div className="space-y-3 pt-1">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-xs sm:text-sm font-bold text-slate-100 flex items-center gap-2">
              <Radio className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Protected IoT, OT/ICS &amp; Cyber-Physical Edge Technologies</span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Low-wattage RISC-V sovereign firewalls and open-source DPI engines protecting constrained IoT, healthcare IoMT, energy, rail, maritime, and 5G MEC networks.
            </p>
          </div>
          <span className="text-[11px] font-mono text-emerald-400 shrink-0">
            6 Cyber-Physical Domains Covered
          </span>
        </div>

        <div
          className={`grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 border border-slate-800 rounded-lg divide-y md:divide-y-0 ${
            powerEfficiencyDarkMode ? 'bg-black' : 'bg-slate-950'
          }`}
        >
          {PROTECTED_IOT_AND_ADJACENT_TECHNOLOGIES.map((tech, idx) => (
            <div
              key={tech.id}
              className={`p-3.5 space-y-1.5 border-slate-800 ${
                idx >= 3 ? 'xl:border-t' : ''
              } ${idx % 3 !== 0 ? 'xl:border-l' : ''} ${idx % 2 !== 0 ? 'md:border-l xl:border-l' : ''}`}
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-100">{tech.domain}</span>
                <span className="text-[10px] font-mono text-emerald-400 shrink-0 tabular-nums">
                  {tech.powerEnvelope}
                </span>
              </div>
              <div className="text-[11px] font-mono text-cyan-300 leading-snug">
                {tech.protocolsAndDevices}
              </div>
              <div className="text-[11px] text-slate-300">
                Stack: <span className="font-mono text-slate-200">{tech.siliconStack}</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Mitigates: {tech.threatsMitigated}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Architectural Engineering Guidance Footer */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
        <div
          className={`p-3.5 rounded-lg border border-slate-800 space-y-1 ${
            powerEfficiencyDarkMode ? 'bg-black' : 'bg-slate-950'
          }`}
        >
          <div className="font-semibold text-emerald-300 flex items-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Where RISC-V Excels for Sovereign Firewalls &amp; IoT</span>
          </div>
          <p className="text-slate-400 leading-relaxed">
            Pairing open RISC-V vector cores (RVV 1.0) with OpenTitan / Caliptra Roots of Trust delivers up to{' '}
            <span className="font-mono text-slate-200 tabular-nums">7.2 TOPS/W</span> for inline IoT/OT deep packet inspection and PQC WireGuard tunneling while giving ANSSI auditors full RTL visibility with zero U.S. CLOUD Act firmware dependencies.
          </p>
        </div>

        <div
          className={`p-3.5 rounded-lg border border-slate-800 space-y-1 ${
            powerEfficiencyDarkMode ? 'bg-black' : 'bg-slate-950'
          }`}
        >
          <div className="font-semibold text-cyan-300 flex items-center gap-1.5">
            <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Hybrid Role of NVIDIA, ARM &amp; x86 Counterparts</span>
          </div>
          <p className="text-slate-400 leading-relaxed">
            NVIDIA GPUs/DPUs excel at offline deep-learning training and 400GbE switching, but closed CUDA/DOCA binary blobs limit SecNumCloud 3.2 qualification. Deploy{' '}
            <span className="text-slate-200 font-medium">
              RISC-V appliances at every sovereign perimeter and IoT/OT substation
            </span>{' '}
            and isolate GPU clusters to offline training enclaves.
          </p>
        </div>
      </div>
    </section>
  );
};
