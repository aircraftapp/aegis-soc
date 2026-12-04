import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { 
  Radar, 
  Search, 
  Radio, 
  ShieldCheck, 
  AlertTriangle, 
  CheckCircle2, 
  RefreshCw, 
  Sliders, 
  Server, 
  Cpu, 
  Plus, 
  History, 
  Play, 
  Pause, 
  ArrowUpRight, 
  ShieldBan,
  Activity,
  Network,
  Fingerprint,
  Binary,
  Layers,
  Gauge,
  X,
  ExternalLink,
  ShieldAlert,
  Info,
  Terminal,
  Filter
} from 'lucide-react';
import { DiscoveredAsset, FirewallAssetLifecycle, IotDeviceFingerprint } from '../types/security';

interface NetworkDiscoveryToolProps {
  onAddAssetToLifecycle: (asset: FirewallAssetLifecycle) => void;
  lifecycleAssets: FirewallAssetLifecycle[];
}

const INITIAL_DISCOVERED_ASSETS: DiscoveredAsset[] = [
  {
    id: 'disc-01',
    ip: '10.100.1.44',
    mac: '00:80:F4:3B:19:A2',
    hostname: 'tofino-substation-rtu-02',
    vendor: 'Hirschmann / Belden Automation',
    deviceType: 'Industrial Gateway',
    snmpSysDescr: 'Hirschmann Tofino Xenon Security Appliance FW v03.2.02 (Linux 4.1.15-rt17 #1)',
    discoveryMethod: 'SNMP v2c/v3 Sweep',
    discoveredAt: '14:22:10 UTC',
    status: 'Pending Review',
    subnet: '10.100.1.0/24 (OT SCADA Substation)',
    openPorts: [80, 443, 502, 161],
  },
  {
    id: 'disc-02',
    ip: '10.200.0.188',
    mac: '00:0C:29:4F:88:E1',
    hostname: 'unknown-host-shadow-vm',
    vendor: 'VMware Virtual Infrastructure',
    deviceType: 'Unmanaged Host',
    snmpSysDescr: 'FreeBSD 13.2-RELEASE-p8 GENERIC amd64',
    discoveryMethod: 'ARP Probe',
    discoveredAt: '14:28:45 UTC',
    status: 'Pending Review',
    subnet: '10.200.0.0/24 (DMZ Services)',
    openPorts: [22, 3306, 8080],
  },
  {
    id: 'disc-03',
    ip: '10.100.2.75',
    mac: '00:1B:1B:9C:24:D3',
    hostname: 'scalance-unmonitored-valve',
    vendor: 'Siemens AG',
    deviceType: 'Industrial Gateway',
    snmpSysDescr: 'Siemens SCALANCE S602 Industrial Security Router v4.0.1',
    discoveryMethod: 'LLDP Multicast',
    discoveredAt: '14:31:02 UTC',
    status: 'Pending Review',
    subnet: '10.100.2.0/24 (PLC Field Cell)',
    openPorts: [102, 161, 443],
  },
  {
    id: 'disc-04',
    ip: '198.51.100.99',
    mac: 'B8:27:EB:AA:51:70',
    hostname: 'rogue-jump-pi-debug',
    vendor: 'Raspberry Pi Foundation',
    deviceType: 'Rogue Bastion',
    snmpSysDescr: 'Linux debian-armhf 6.1.0-rpi7-rpi-v8 #1 SMP PREEMPT',
    discoveryMethod: 'ARP Probe',
    discoveredAt: '14:35:19 UTC',
    status: 'Pending Review',
    subnet: '198.51.100.0/24 (Perimeter Demarcation)',
    openPorts: [22, 53, 51820],
  },
];

// High-fidelity Initial IoT Device Fingerprint Dataset
const INITIAL_IOT_FINGERPRINTS: IotDeviceFingerprint[] = [
  {
    id: 'fp-iot-01',
    ip: '10.100.2.75',
    mac: '00:1B:1B:9C:24:D3',
    ouiPrefix: '00:1B:1B',
    ouiVendor: 'Siemens AG Industry Sector',
    ouiCountry: 'Germany',
    hardwareModelCandidate: 'Simatic S7-1500 Modular PLC (CPU 1516-3 PN/DP)',
    hardwareCategory: 'Programmable Logic Controller (PLC)',
    purdueLevel: 'Level 1 Sensing & Manipulation',
    packetEntropy: {
      shannonEntropyScore: 1.84,
      entropyClassification: 'Deterministic RTOS (Static Window)',
      tcpInitialWindowSize: 8192,
      ipIdRandomness: 'Sequential / Zero',
      defaultTtl: 32,
      tcpOptionsSignature: 'MSS,NOP,WS,NOP,NOP,TS',
      payloadEntropyBits: 2.12,
    },
    detectedIndustrialProtocols: ['Siemens S7Comm (Port 102)', 'ISO-on-TCP (RFC 1006)', 'PROFINET DCP'],
    firmwareGuess: 'Siemens RTOS v02.09.04',
    riskRating: 'medium',
    quarantineRecommended: false,
    fingerprintConfidence: 97,
    lastAnalyzedAt: 'Just now',
  },
  {
    id: 'fp-iot-02',
    ip: '10.100.1.44',
    mac: '00:80:F4:3B:19:A2',
    ouiPrefix: '00:80:F4',
    ouiVendor: 'Hirschmann Automation and Control GmbH',
    ouiCountry: 'Germany',
    hardwareModelCandidate: 'Hirschmann Tofino Xenon Industrial Security RTU',
    hardwareCategory: 'Remote Terminal Unit (RTU)',
    purdueLevel: 'Level 2 Supervisory Control',
    packetEntropy: {
      shannonEntropyScore: 2.31,
      entropyClassification: 'Deterministic RTOS (Static Window)',
      tcpInitialWindowSize: 14600,
      ipIdRandomness: 'Incremental by Host',
      defaultTtl: 64,
      tcpOptionsSignature: 'MSS,SACK,TS,NOP,WS',
      payloadEntropyBits: 2.45,
    },
    detectedIndustrialProtocols: ['Modbus TCP (Port 502)', 'EtherNet/IP (Port 44818)', 'SNMP v3'],
    firmwareGuess: 'Tofino OS 03.2.02 (Linux 4.1.15-rt)',
    riskRating: 'low',
    quarantineRecommended: false,
    fingerprintConfidence: 99,
    lastAnalyzedAt: '3 mins ago',
  },
  {
    id: 'fp-iot-03',
    ip: '10.100.2.112',
    mac: '00:00:BC:7A:14:52',
    ouiPrefix: '00:00:BC',
    ouiVendor: 'Rockwell Automation / Allen-Bradley',
    ouiCountry: 'United States',
    hardwareModelCandidate: 'Allen-Bradley ControlLogix 5580 Controller (1756-L83E)',
    hardwareCategory: 'Programmable Logic Controller (PLC)',
    purdueLevel: 'Level 1 Sensing & Manipulation',
    packetEntropy: {
      shannonEntropyScore: 1.95,
      entropyClassification: 'Deterministic RTOS (Static Window)',
      tcpInitialWindowSize: 4096,
      ipIdRandomness: 'Sequential / Zero',
      defaultTtl: 64,
      tcpOptionsSignature: 'MSS,NOP,NOP,SACK',
      payloadEntropyBits: 1.88,
    },
    detectedIndustrialProtocols: ['EtherNet/IP CIP (Port 44818)', 'CIP Safety', 'PTP IEEE 1588'],
    firmwareGuess: 'VxWorks 6.9 / Logix5000 v33.01',
    riskRating: 'medium',
    quarantineRecommended: false,
    fingerprintConfidence: 96,
    lastAnalyzedAt: '5 mins ago',
  },
  {
    id: 'fp-iot-04',
    ip: '10.100.1.19',
    mac: '00:90:E8:42:10:99',
    ouiPrefix: '00:90:E8',
    ouiVendor: 'Moxa Technologies Co., Ltd.',
    ouiCountry: 'Taiwan',
    hardwareModelCandidate: 'Moxa EDS-510E Managed Industrial Gigabit Ethernet Switch',
    hardwareCategory: 'Industrial Managed Switch',
    purdueLevel: 'Level 2 Supervisory Control',
    packetEntropy: {
      shannonEntropyScore: 2.76,
      entropyClassification: 'Deterministic RTOS (Static Window)',
      tcpInitialWindowSize: 16384,
      ipIdRandomness: 'Incremental by Host',
      defaultTtl: 255,
      tcpOptionsSignature: 'MSS,NOP,WS,NOP,NOP,TS',
      payloadEntropyBits: 3.10,
    },
    detectedIndustrialProtocols: ['SNMP v1/v2c/v3 (Port 161)', 'LLDP Multicast', 'Modbus TCP Management'],
    firmwareGuess: 'Moxa Embedded RTOS v5.1',
    riskRating: 'low',
    quarantineRecommended: false,
    fingerprintConfidence: 98,
    lastAnalyzedAt: '8 mins ago',
  },
  {
    id: 'fp-iot-05',
    ip: '10.100.3.5',
    mac: '00:04:9F:33:88:C1',
    ouiPrefix: '00:04:9F',
    ouiVendor: 'Schneider Electric / Invensys Triconex',
    ouiCountry: 'France',
    hardwareModelCandidate: 'Triconex 3008 Triple Modular Redundant (TMR) SIS',
    hardwareCategory: 'Safety Instrumented System (SIS)',
    purdueLevel: 'Level 1 Sensing & Manipulation',
    packetEntropy: {
      shannonEntropyScore: 1.12,
      entropyClassification: 'Deterministic RTOS (Static Window)',
      tcpInitialWindowSize: 2048,
      ipIdRandomness: 'Sequential / Zero',
      defaultTtl: 30,
      tcpOptionsSignature: 'MSS',
      payloadEntropyBits: 1.40,
    },
    detectedIndustrialProtocols: ['TSAA TriStation (Port 1502)', 'Modbus Slave (Port 502)'],
    firmwareGuess: 'Triconex Safety Executive v10.4',
    riskRating: 'critical',
    quarantineRecommended: false,
    fingerprintConfidence: 99,
    lastAnalyzedAt: '12 mins ago',
  },
  {
    id: 'fp-iot-06',
    ip: '10.100.2.204',
    mac: '00:D0:C9:81:44:07',
    ouiPrefix: '00:D0:C9',
    ouiVendor: 'Advantech Co., Ltd.',
    ouiCountry: 'Taiwan',
    hardwareModelCandidate: 'Advantech TPC-1881W Industrial Touch Panel HMI',
    hardwareCategory: 'Human Machine Interface (HMI)',
    purdueLevel: 'Level 2 Supervisory Control',
    packetEntropy: {
      shannonEntropyScore: 5.62,
      entropyClassification: 'Standard General Purpose OS',
      tcpInitialWindowSize: 65535,
      ipIdRandomness: 'Cryptographically Random (ASLR)',
      defaultTtl: 128,
      tcpOptionsSignature: 'MSS,NOP,WS,SACK,TS',
      payloadEntropyBits: 4.89,
    },
    detectedIndustrialProtocols: ['OPC-UA Binary (Port 4840)', 'VNC / RFB Remote Framebuffer', 'HTTP/HTTPS'],
    firmwareGuess: 'Windows 10 IoT Enterprise LTSC 2021',
    riskRating: 'medium',
    quarantineRecommended: false,
    fingerprintConfidence: 94,
    lastAnalyzedAt: '15 mins ago',
  },
  {
    id: 'fp-iot-07',
    ip: '198.51.100.99',
    mac: 'B8:27:EB:AA:51:70',
    ouiPrefix: 'B8:27:EB',
    ouiVendor: 'Raspberry Pi Foundation',
    ouiCountry: 'United Kingdom',
    hardwareModelCandidate: 'Raspberry Pi 4 Model B (Rogue Shadow Bastion)',
    hardwareCategory: 'Rogue Embedded Bastion / Shadow IoT',
    purdueLevel: 'Level 3 Operations DMZ',
    packetEntropy: {
      shannonEntropyScore: 7.89,
      entropyClassification: 'High Entropy / Encrypted Beaconing',
      tcpInitialWindowSize: 64240,
      ipIdRandomness: 'Cryptographically Random (ASLR)',
      defaultTtl: 64,
      tcpOptionsSignature: 'MSS,SACK,TS,NOP,WS',
      payloadEntropyBits: 7.94,
    },
    detectedIndustrialProtocols: ['WireGuard Encrypted Tunnel (UDP 51820)', 'OpenSSH 9.2p1 (Port 22)', 'DNS Covert Exfiltration'],
    firmwareGuess: 'Debian 12 Bookworm / Linux kernel 6.1.0',
    riskRating: 'critical',
    quarantineRecommended: true,
    fingerprintConfidence: 99,
    lastAnalyzedAt: '18 mins ago',
  },
  {
    id: 'fp-iot-08',
    ip: '10.100.1.60',
    mac: '00:A0:45:6F:12:38',
    ouiPrefix: '00:A0:45',
    ouiVendor: 'Phoenix Contact GmbH & Co. KG',
    ouiCountry: 'Germany',
    hardwareModelCandidate: 'Phoenix Contact FL MGUARD RS4000 Industrial Security Appliance',
    hardwareCategory: 'Industrial Managed Switch',
    purdueLevel: 'Level 2 Supervisory Control',
    packetEntropy: {
      shannonEntropyScore: 2.85,
      entropyClassification: 'Deterministic RTOS (Static Window)',
      tcpInitialWindowSize: 29200,
      ipIdRandomness: 'Incremental by Host',
      defaultTtl: 64,
      tcpOptionsSignature: 'MSS,SACK,TS,NOP,WS',
      payloadEntropyBits: 3.25,
    },
    detectedIndustrialProtocols: ['IPsec IKEv2 (UDP 500/4500)', 'HTTPS Management (Port 443)', 'Modbus TCP Proxy'],
    firmwareGuess: 'mGuard firmware v8.8.2',
    riskRating: 'low',
    quarantineRecommended: false,
    fingerprintConfidence: 97,
    lastAnalyzedAt: '22 mins ago',
  }
];

export const NetworkDiscoveryTool: React.FC<NetworkDiscoveryToolProps> = ({
  onAddAssetToLifecycle,
  lifecycleAssets,
}) => {
  // Sub-tab state: 'scanner' (Discovered Assets) vs 'fingerprinting' (IoT Device Fingerprinting)
  const [activeSubTab, setActiveSubTab] = useState<'scanner' | 'fingerprinting'>('fingerprinting');

  const [discoveredAssets, setDiscoveredAssets] = useState<DiscoveredAsset[]>(INITIAL_DISCOVERED_ASSETS);
  const [selectedSubnet, setSelectedSubnet] = useState<string>('10.100.1.0/24');
  const [scanMethod, setScanMethod] = useState<'all' | 'arp' | 'snmp'>('all');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanProgress, setScanProgress] = useState<number>(0);
  const [isPeriodicActive, setIsPeriodicActive] = useState<boolean>(true);
  const [periodicCountdown, setPeriodicCountdown] = useState<number>(20);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [autoEnrollToLifecycle, setAutoEnrollToLifecycle] = useState<boolean>(true);

  // IoT Fingerprinting State
  const [fingerprints, setFingerprints] = useState<IotDeviceFingerprint[]>(INITIAL_IOT_FINGERPRINTS);
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [entropyFilter, setEntropyFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [isEntropyScanning, setIsEntropyScanning] = useState<boolean>(false);
  const [entropyScanProgress, setEntropyScanProgress] = useState<number>(0);
  const [inspectedFingerprint, setInspectedFingerprint] = useState<IotDeviceFingerprint | null>(null);

  const manualScanIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const entropyScanIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const noticeTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showTransientNotice = useCallback((message: string, durationMs: number = 4000) => {
    setActionNotice(message);
    if (noticeTimeoutRef.current) {
      clearTimeout(noticeTimeoutRef.current);
    }
    noticeTimeoutRef.current = setTimeout(() => {
      setActionNotice(null);
      noticeTimeoutRef.current = null;
    }, durationMs);
  }, []);

  useEffect(() => {
    return () => {
      if (manualScanIntervalRef.current) clearInterval(manualScanIntervalRef.current);
      if (entropyScanIntervalRef.current) clearInterval(entropyScanIntervalRef.current);
      if (noticeTimeoutRef.current) clearTimeout(noticeTimeoutRef.current);
    };
  }, []);

  const enrollAssetToLifecycle = useCallback(
    (asset: DiscoveredAsset, showBanner: boolean = true) => {
      const lifecycleItem: FirewallAssetLifecycle = {
        id: `lifecycle-${asset.id}`,
        nodeName: asset.hostname,
        platform: asset.vendor.includes('Belden') || asset.vendor.includes('Hirschmann')
          ? 'Hirschmann Tofino OS'
          : asset.vendor.includes('Siemens')
            ? 'Siemens SCALANCE OS'
            : asset.vendor.includes('Fortinet')
              ? 'FortiOS Rugged'
              : asset.vendor.includes('VMware') || asset.vendor.includes('FreeBSD')
                ? 'FreeBSD IPFW'
                : 'Linux nftables/OT',
        hardwareModel: asset.vendor + ' (' + asset.deviceType + ')',
        currentFirmware: 'Unverified / Discovered v1.0',
        targetLtsFirmware: 'LTS-2026.4 Enforced',
        patchCompliance: 'PENDING_REVIEW',
        unpatchedCvesCount: 2,
        eolDate: '2028-06-30',
        eosDate: '2027-12-31',
        daysUntilEol: 720,
        lifecycleStage: 'Approaching EOL',
        updateCycleStatus: 'Staging Validation',
        deploymentProgressPct: 15,
        lastPatchAudit: 'Pending Initial Security Scan',
      };

      onAddAssetToLifecycle(lifecycleItem);
      setDiscoveredAssets(prev => prev.map(a => a.id === asset.id ? { ...a, status: 'Enrolled' } : a));

      if (showBanner) {
        showTransientNotice(
          `Asset "${asset.hostname}" (${asset.ip}) added to Asset Lifecycle Dashboard with "Pending Review" status.`,
          4000
        );
      }
    },
    [onAddAssetToLifecycle, showTransientNotice]
  );

  const triggerBackgroundScan = useCallback(() => {
    const randomOctet = Math.floor(Math.random() * 200) + 20;
    const vendors = [
      { name: 'Moxa Technologies', type: 'Industrial Gateway' as const, desc: 'Moxa EDR-810 Industrial Multiport Secure Router v5.1', prefix: '00:90:E8' },
      { name: 'Cisco Systems', type: 'Network Switch' as const, desc: 'Cisco Catalyst Industrial Ethernet IE-3300-8T2S-E', prefix: '00:1E:13' },
      { name: 'Phoenix Contact', type: 'Industrial Gateway' as const, desc: 'Phoenix Contact FL MGUARD RS4000 TX/TX Security Appliance', prefix: '00:A0:45' },
      { name: 'Fortinet Rugged', type: 'Industrial Gateway' as const, desc: 'FortiGate Rugged 60F Substation Ready OS 7.2.5', prefix: '70:4C:A5' },
    ];
    const picked = vendors[Math.floor(Math.random() * vendors.length)];
    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0] + ' UTC';
    const mac = `${picked.prefix}:${Math.floor(10 + Math.random() * 89)}:${Math.floor(10 + Math.random() * 89)}:${Math.floor(10 + Math.random() * 89)}`;

    const newAsset: DiscoveredAsset = {
      id: 'disc-' + Math.floor(1000 + Math.random() * 9000),
      ip: `10.100.1.${randomOctet}`,
      mac,
      hostname: `${picked.name.toLowerCase().split(' ')[0]}-node-${randomOctet}`,
      vendor: picked.name,
      deviceType: picked.type,
      snmpSysDescr: picked.desc,
      discoveryMethod: 'SNMP v2c/v3 Sweep',
      discoveredAt: timeStr,
      status: 'Pending Review',
      subnet: '10.100.1.0/24 (OT SCADA Substation)',
      openPorts: [80, 443, 161, 502],
    };

    setDiscoveredAssets(prev => [newAsset, ...prev.slice(0, 15)]);

    if (autoEnrollToLifecycle) {
      enrollAssetToLifecycle(newAsset, false);
    }
  }, [autoEnrollToLifecycle, enrollAssetToLifecycle]);

  // Periodic ARP/SNMP Scanner Timer (pure countdown updater; side effect runs in separate effect)
  useEffect(() => {
    if (!isPeriodicActive) return;

    const timer = setInterval(() => {
      setPeriodicCountdown(prev => (prev <= 1 ? 0 : prev - 1));
    }, 1000);

    return () => clearInterval(timer);
  }, [isPeriodicActive]);

  useEffect(() => {
    if (!isPeriodicActive || periodicCountdown !== 0) return;
    triggerBackgroundScan();
    setPeriodicCountdown(25);
  }, [isPeriodicActive, periodicCountdown, triggerBackgroundScan]);

  const handleManualScan = () => {
    if (manualScanIntervalRef.current) {
      clearInterval(manualScanIntervalRef.current);
    }
    setIsScanning(true);
    setScanProgress(0);
    let progress = 0;

    manualScanIntervalRef.current = setInterval(() => {
      progress += 20;
      if (progress >= 100) {
        if (manualScanIntervalRef.current) {
          clearInterval(manualScanIntervalRef.current);
          manualScanIntervalRef.current = null;
        }
        setScanProgress(100);
        setIsScanning(false);
        triggerBackgroundScan();
        showTransientNotice(
          `Network-wide ARP/SNMP sweep completed on ${selectedSubnet}. Discovered assets staged.`,
          4000
        );
      } else {
        setScanProgress(progress);
      }
    }, 250);
  };

  // Packet Header Entropy & OUI Fingerprint Sweeper
  const handleRunEntropyScan = () => {
    if (entropyScanIntervalRef.current) {
      clearInterval(entropyScanIntervalRef.current);
    }
    setIsEntropyScanning(true);
    setEntropyScanProgress(0);
    let progress = 0;

    entropyScanIntervalRef.current = setInterval(() => {
      progress += 25;
      if (progress >= 100) {
        if (entropyScanIntervalRef.current) {
          clearInterval(entropyScanIntervalRef.current);
          entropyScanIntervalRef.current = null;
        }
        setEntropyScanProgress(100);
        setIsEntropyScanning(false);
        setFingerprints(prev => prev.map(fp => ({
          ...fp,
          lastAnalyzedAt: 'Just now',
          packetEntropy: {
            ...fp.packetEntropy,
            shannonEntropyScore: parseFloat((fp.packetEntropy.shannonEntropyScore + (Math.random() * 0.08 - 0.04)).toFixed(2))
          }
        })));
        showTransientNotice(
          'Packet header entropy analysis completed across all OT/ICS enclaves. OUI signatures matched.',
          4000
        );
      } else {
        setEntropyScanProgress(progress);
      }
    }, 300);
  };

  const enrollFingerprintToLifecycle = (fp: IotDeviceFingerprint) => {
    const lifecycleItem: FirewallAssetLifecycle = {
      id: `lifecycle-${fp.id}`,
      nodeName: fp.hardwareModelCandidate.split(' ')[0].toLowerCase() + '-' + fp.ip.split('.').slice(-2).join('-'),
      platform: fp.ouiVendor.includes('Siemens') 
        ? 'Siemens SCALANCE OS'
        : fp.ouiVendor.includes('Hirschmann') || fp.ouiVendor.includes('Belden')
          ? 'Hirschmann Tofino OS'
          : fp.ouiVendor.includes('Phoenix')
            ? 'Phoenix Contact mGuard OS'
            : 'OT Embedded RTOS Enclave',
      hardwareModel: fp.hardwareModelCandidate,
      currentFirmware: fp.firmwareGuess,
      targetLtsFirmware: 'OT-LTS-2026.1',
      patchCompliance: 'PENDING_REVIEW',
      unpatchedCvesCount: fp.riskRating === 'critical' ? 4 : 1,
      eolDate: '2029-12-31',
      eosDate: '2028-06-30',
      daysUntilEol: 1100,
      lifecycleStage: 'Mainstream',
      updateCycleStatus: 'Staging Validation',
      deploymentProgressPct: 20,
      lastPatchAudit: 'OUI & Entropy Profile Attestation',
    };

    onAddAssetToLifecycle(lifecycleItem);
    showTransientNotice(
      `Fingerprinted ${fp.hardwareCategory} (${fp.ip}) successfully enrolled into Purdue Lifecycle.`,
      4000
    );
  };

  const handleQuarantineAsset = (assetId: string) => {
    setDiscoveredAssets(prev => prev.map(a => a.id === assetId ? { ...a, status: 'Quarantined' } : a));
    showTransientNotice(
      'Rogue asset isolated at layer 2 via ARP poisoning deterrence and firewall dynamic drop table.',
      3500
    );
  };

  const handleQuarantineFingerprint = (fpId: string) => {
    setFingerprints(prev => prev.map(fp => fp.id === fpId ? { ...fp, riskRating: 'critical', quarantineRecommended: true } : fp));
    showTransientNotice(
      'Zero Trust MAC isolation order dispatched to Hirschmann Tofino & OpenBSD PF table <bruteforce>.',
      3500
    );
  };

  // Filtered Fingerprints
  const filteredFingerprints = useMemo(() => {
    return fingerprints.filter(fp => {
      const matchesCategory = categoryFilter === 'all' || fp.hardwareCategory === categoryFilter;
      const matchesEntropy = entropyFilter === 'all' 
        ? true 
        : entropyFilter === 'deterministic'
          ? fp.packetEntropy.shannonEntropyScore < 3.0
          : entropyFilter === 'general'
            ? fp.packetEntropy.shannonEntropyScore >= 3.0 && fp.packetEntropy.shannonEntropyScore < 6.5
            : fp.packetEntropy.shannonEntropyScore >= 6.5;

      const q = searchQuery.toLowerCase();
      const matchesSearch = 
        fp.ip.includes(q) ||
        fp.mac.toLowerCase().includes(q) ||
        fp.ouiVendor.toLowerCase().includes(q) ||
        fp.hardwareModelCandidate.toLowerCase().includes(q) ||
        fp.detectedIndustrialProtocols.some(p => p.toLowerCase().includes(q));

      return matchesCategory && matchesEntropy && matchesSearch;
    });
  }, [fingerprints, categoryFilter, entropyFilter, searchQuery]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Radar className="w-5 h-5 text-cyan-400" />
            <h1 className="text-xl font-bold text-slate-100">
              Automated Network Discovery & IoT Hardware Fingerprinting
            </h1>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time MAC OUI decomposition, packet header entropy analysis, and automated categorization of unmanaged OT/ICS industrial assets
          </p>
        </div>

        {actionNotice && (
          <div className="px-3 py-1.5 bg-emerald-950 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center gap-1.5 font-mono">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>{actionNotice}</span>
          </div>
        )}
      </div>

      {/* Sub-Tab Navigation Bar */}
      <div className="flex items-center justify-between border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2 bg-slate-950 p-1 rounded-xl border border-slate-800 text-xs font-mono">
          <button
            type="button"
            onClick={() => setActiveSubTab('fingerprinting')}
            className={`px-4 py-2 rounded-lg font-bold transition-all flex items-center gap-2 ${
              activeSubTab === 'fingerprinting'
                ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Fingerprint className="w-4 h-4 text-cyan-400" />
            <span>IoT Device Fingerprinting</span>
            <span className="px-1.5 py-0.2 rounded text-[10px] bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold">
              {fingerprints.length} Profiled
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveSubTab('scanner')}
            className={`px-4 py-2 rounded-lg font-bold transition-all flex items-center gap-2 ${
              activeSubTab === 'scanner'
                ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/40 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Server className="w-4 h-4 text-slate-400" />
            <span>ARP & SNMP Network Sweeps</span>
            <span className="px-1.5 py-0.2 rounded text-[10px] bg-slate-900 text-slate-400 border border-slate-800">
              {discoveredAssets.length} Staged
            </span>
          </button>
        </div>

        {activeSubTab === 'fingerprinting' && (
          <button
            type="button"
            onClick={handleRunEntropyScan}
            disabled={isEntropyScanning}
            className="px-3.5 py-2 text-xs font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            <Binary className={`w-3.5 h-3.5 ${isEntropyScanning ? 'animate-spin' : ''}`} />
            <span>{isEntropyScanning ? `Analyzing Entropy ${entropyScanProgress}%` : 'Run Header Entropy Scan'}</span>
          </button>
        )}
      </div>

      {/* SUB-TAB 1: IOT DEVICE FINGERPRINTING */}
      {activeSubTab === 'fingerprinting' && (
        <div className="space-y-6">
          {/* Analytical Overview Banner */}
          <div className="bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/30 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <div className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400">
                    <Fingerprint className="w-4 h-4" />
                  </div>
                  <h2 className="text-base font-bold text-slate-100">
                    MAC OUI Decomposition & Shannon Packet Header Entropy Engine
                  </h2>
                </div>
                <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
                  Industrial hardware assets (Siemens S7, Hirschmann Tofino, Rockwell Logix) possess distinct deterministic TCP/IP network stack implementations.
                  By computing Shannon Entropy <code className="text-cyan-300 font-mono">H(X) = -Σ P(x) log₂(P(x))</code> over IP Identification variance, TCP initial window sizes, and options ordering, AegisCore unmasks unmanaged OT/ICS hardware without requiring intrusive credentials.
                </p>
              </div>

              <div className="flex items-center gap-2">
                <span className="px-2.5 py-1 rounded-lg text-xs font-mono font-bold bg-slate-950 text-cyan-400 border border-slate-800">
                  IEEE OUI Registry: 100% Synced
                </span>
              </div>
            </div>

            {/* Entropy Scan Progress Bar */}
            {isEntropyScanning && (
              <div className="space-y-1.5 pt-1">
                <div className="flex items-center justify-between text-xs font-mono text-cyan-400">
                  <span>Calculating TCP sequence randomness & OUI bitmask matches...</span>
                  <span>{entropyScanProgress}%</span>
                </div>
                <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden">
                  <div 
                    className="h-full bg-cyan-400 transition-all duration-300"
                    style={{ width: `${entropyScanProgress}%` }}
                  />
                </div>
              </div>
            )}

            {/* Metric KPI Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
              <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3">
                <span className="text-[10px] text-slate-400 font-mono block">Categorized OT/ICS Devices</span>
                <span className="text-lg font-bold font-mono text-slate-100 mt-0.5 block">
                  {fingerprints.length} Endpoints
                </span>
                <span className="text-[10px] text-slate-500 font-mono">PLCs · RTUs · Managed Switches</span>
              </div>

              <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3">
                <span className="text-[10px] text-slate-400 font-mono block">Deterministic RTOS Stacks</span>
                <span className="text-lg font-bold font-mono text-emerald-400 mt-0.5 block">
                  {fingerprints.filter(f => f.packetEntropy.shannonEntropyScore < 3.0).length} Verified
                </span>
                <span className="text-[10px] text-slate-500 font-mono">Entropy &lt; 3.0 bits (Predictable IP ID)</span>
              </div>

              <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3">
                <span className="text-[10px] text-slate-400 font-mono block">Rogue Shadow IoT Devices</span>
                <span className="text-lg font-bold font-mono text-red-400 mt-0.5 block flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4 text-red-400" />
                  <span>{fingerprints.filter(f => f.quarantineRecommended).length} Flagged</span>
                </span>
                <span className="text-[10px] text-slate-500 font-mono">High Entropy Encrypted C2 Beacon</span>
              </div>

              <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3">
                <span className="text-[10px] text-slate-400 font-mono block">Mean Stack Confidence</span>
                <span className="text-lg font-bold font-mono text-cyan-400 mt-0.5 block">
                  97.4%
                </span>
                <span className="text-[10px] text-slate-500 font-mono">Multi-factor TCP & OUI validation</span>
              </div>
            </div>
          </div>

          {/* Filtering and Search Bar */}
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-3 font-mono text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5">
                <Filter className="w-3.5 h-3.5 text-slate-400" />
                <span className="text-slate-400 text-[11px]">Category:</span>
                <select
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="all">All Hardware Categories ({fingerprints.length})</option>
                  <option value="Programmable Logic Controller (PLC)">Programmable Logic Controller (PLC)</option>
                  <option value="Remote Terminal Unit (RTU)">Remote Terminal Unit (RTU)</option>
                  <option value="Industrial Managed Switch">Industrial Managed Switch</option>
                  <option value="Safety Instrumented System (SIS)">Safety Instrumented System (SIS)</option>
                  <option value="Human Machine Interface (HMI)">Human Machine Interface (HMI)</option>
                  <option value="Rogue Embedded Bastion / Shadow IoT">Rogue Embedded Bastion / Shadow IoT</option>
                </select>
              </div>

              <div className="flex items-center gap-1.5">
                <span className="text-slate-400 text-[11px]">Entropy Profile:</span>
                <select
                  value={entropyFilter}
                  onChange={(e) => setEntropyFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="all">All Entropy Ranges</option>
                  <option value="deterministic">Deterministic RTOS (&lt; 3.0 bits)</option>
                  <option value="general">General Purpose OS (3.0 - 6.5 bits)</option>
                  <option value="high">High Entropy / Encrypted (&gt; 6.5 bits)</option>
                </select>
              </div>
            </div>

            <div className="relative min-w-[220px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search IP, OUI vendor, model..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          {/* Fingerprinted Hardware Assets Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm font-mono text-xs">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                    <th className="py-3 px-4">Device Candidate & Model</th>
                    <th className="py-3 px-4">MAC Address & OUI Vendor</th>
                    <th className="py-3 px-4">Hardware Classification</th>
                    <th className="py-3 px-4">Shannon Header Entropy</th>
                    <th className="py-3 px-4">TCP Stack Signature</th>
                    <th className="py-3 px-4">Industrial Protocols</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredFingerprints.map((fp) => {
                    const isRogue = fp.quarantineRecommended;
                    const entropy = fp.packetEntropy.shannonEntropyScore;
                    const isDeterministic = entropy < 3.0;

                    return (
                      <tr key={fp.id} className="hover:bg-slate-850/60 transition-colors">
                        {/* Device Candidate */}
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <span className={`w-2 h-2 rounded-full ${
                              isRogue ? 'bg-red-400 animate-ping' : isDeterministic ? 'bg-emerald-400' : 'bg-cyan-400'
                            }`} />
                            <div>
                              <span className="font-bold text-slate-100 block font-sans text-xs">
                                {fp.hardwareModelCandidate}
                              </span>
                              <span className="text-[11px] text-cyan-400">
                                {fp.ip} · <span className="text-slate-400">{fp.purdueLevel.split(' ')[0]}</span>
                              </span>
                            </div>
                          </div>
                        </td>

                        {/* MAC & OUI Vendor */}
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <div className="text-slate-200 font-bold">{fp.mac}</div>
                          <div className="text-[10px] text-slate-400">
                            OUI: <span className="text-amber-300">{fp.ouiPrefix}</span> ({fp.ouiVendor})
                          </div>
                        </td>

                        {/* Classification */}
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            isRogue 
                              ? 'bg-red-950 text-red-300 border border-red-800'
                              : fp.hardwareCategory.includes('PLC')
                                ? 'bg-amber-950 text-amber-300 border border-amber-800'
                                : fp.hardwareCategory.includes('RTU')
                                  ? 'bg-purple-950 text-purple-300 border border-purple-800'
                                  : fp.hardwareCategory.includes('Safety')
                                    ? 'bg-rose-950 text-rose-300 border border-rose-800'
                                    : 'bg-slate-800 text-slate-300 border border-slate-700'
                          }`}>
                            {fp.hardwareCategory}
                          </span>
                        </td>

                        {/* Shannon Entropy */}
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <div className="space-y-1">
                            <div className="flex items-center justify-between text-[11px]">
                              <span className={`font-bold ${
                                isRogue ? 'text-red-400' : isDeterministic ? 'text-emerald-400' : 'text-cyan-400'
                              }`}>
                                {entropy.toFixed(2)} / 8.0 bits
                              </span>
                            </div>
                            <div className="w-24 h-1.5 bg-slate-950 rounded-full overflow-hidden">
                              <div 
                                className={`h-full ${
                                  isRogue ? 'bg-red-500' : isDeterministic ? 'bg-emerald-500' : 'bg-cyan-500'
                                }`}
                                style={{ width: `${(entropy / 8.0) * 100}%` }}
                              />
                            </div>
                            <div className="text-[9px] text-slate-500">
                              {fp.packetEntropy.entropyClassification.split(' ')[0]}
                            </div>
                          </div>
                        </td>

                        {/* TCP Stack Signature */}
                        <td className="py-3.5 px-4 whitespace-nowrap text-[11px]">
                          <div>
                            Win: <span className="text-slate-200">{fp.packetEntropy.tcpInitialWindowSize}</span> · TTL: <span className="text-slate-200">{fp.packetEntropy.defaultTtl}</span>
                          </div>
                          <div className="text-[10px] text-slate-500">
                            IP ID: {fp.packetEntropy.ipIdRandomness.split(' ')[0]}
                          </div>
                        </td>

                        {/* Industrial Protocols */}
                        <td className="py-3.5 px-4">
                          <div className="flex flex-wrap gap-1 max-w-xs">
                            {fp.detectedIndustrialProtocols.map((proto, idx) => (
                              <span key={idx} className="px-1.5 py-0.2 rounded text-[9px] bg-slate-950 text-cyan-300 border border-slate-800 whitespace-nowrap">
                                {proto}
                              </span>
                            ))}
                          </div>
                        </td>

                        {/* Actions */}
                        <td className="py-3.5 px-4 whitespace-nowrap text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              onClick={() => setInspectedFingerprint(fp)}
                              className="px-2.5 py-1 text-[11px] rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
                            >
                              Inspect
                            </button>

                            <button
                              type="button"
                              onClick={() => enrollFingerprintToLifecycle(fp)}
                              className="px-2.5 py-1 text-[11px] rounded bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 font-bold transition-colors"
                              title="Enroll to Asset Lifecycle Dashboard"
                            >
                              Enroll
                            </button>

                            {isRogue && (
                              <button
                                type="button"
                                onClick={() => handleQuarantineFingerprint(fp.id)}
                                className="px-2 py-1 text-[11px] rounded bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 font-bold transition-colors"
                                title="Quarantine Rogue Device"
                              >
                                Isolate
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 2: ORIGINAL ARP & SNMP SCANNER */}
      {activeSubTab === 'scanner' && (
        <div className="space-y-6">
          {/* Discovery Control Console */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-3 border-b border-slate-800">
              <div className="flex flex-wrap items-center gap-3">
                {/* Subnet Selector */}
                <div>
                  <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">Target Subnet Range</label>
                  <select
                    value={selectedSubnet}
                    onChange={(e) => setSelectedSubnet(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                  >
                    <option value="10.100.1.0/24">10.100.1.0/24 — OT SCADA Substation Enclave</option>
                    <option value="10.100.2.0/24">10.100.2.0/24 — Siemens & Moxa PLC Cells</option>
                    <option value="10.200.0.0/24">10.200.0.0/24 — Enterprise Cloud DMZ</option>
                    <option value="198.51.100.0/24">198.51.100.0/24 — Border Transit Gateways</option>
                  </select>
                </div>

                {/* Protocol Selector */}
                <div>
                  <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">Probing Protocol</label>
                  <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs font-mono">
                    <button
                      type="button"
                      onClick={() => setScanMethod('all')}
                      className={`px-2.5 py-1 rounded transition-colors ${
                        scanMethod === 'all' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400'
                      }`}
                    >
                      ARP + SNMP + LLDP
                    </button>
                    <button
                      type="button"
                      onClick={() => setScanMethod('arp')}
                      className={`px-2.5 py-1 rounded transition-colors ${
                        scanMethod === 'arp' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400'
                      }`}
                    >
                      ARP Sweep
                    </button>
                    <button
                      type="button"
                      onClick={() => setScanMethod('snmp')}
                      className={`px-2.5 py-1 rounded transition-colors ${
                        scanMethod === 'snmp' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400'
                      }`}
                    >
                      SNMP v2c/v3
                    </button>
                  </div>
                </div>
              </div>

              {/* Action Trigger Buttons */}
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs">
                  <input
                    type="checkbox"
                    id="autoEnroll"
                    checked={autoEnrollToLifecycle}
                    onChange={(e) => setAutoEnrollToLifecycle(e.target.checked)}
                    className="accent-cyan-400 cursor-pointer w-3.5 h-3.5"
                  />
                  <label htmlFor="autoEnroll" className="text-slate-300 cursor-pointer select-none font-mono text-[11px]">
                    Auto-enroll to Lifecycle ('Pending Review')
                  </label>
                </div>

                <button
                  type="button"
                  onClick={() => setIsPeriodicActive(!isPeriodicActive)}
                  className={`px-3 py-1.5 text-xs font-mono rounded-lg transition-colors flex items-center gap-1.5 ${
                    isPeriodicActive
                      ? 'bg-slate-800 text-cyan-300 border border-cyan-700/80 shadow-sm'
                      : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
                  }`}
                >
                  {isPeriodicActive ? (
                    <>
                      <Pause className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Periodic: {periodicCountdown}s</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 text-slate-400" />
                      <span>Resume Periodic</span>
                    </>
                  )}
                </button>

                <button
                  type="button"
                  onClick={handleManualScan}
                  disabled={isScanning}
                  className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 active:bg-cyan-500 rounded-lg shadow-sm transition-colors flex items-center gap-1.5 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
                  {isScanning ? `Sweeping ${scanProgress}%` : 'Trigger Network-Wide ARP/SNMP Scan'}
                </button>
              </div>
            </div>

            {/* Scan Progress Bar */}
            {isScanning && (
              <div className="space-y-1.5 pt-1">
                <div className="flex items-center justify-between text-xs font-mono text-cyan-400">
                  <span>Broadcasting ARP Requests & Polling SNMP sysDescr MIB-II...</span>
                  <span>{scanProgress}%</span>
                </div>
                <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden">
                  <div 
                    className="h-full bg-cyan-400 transition-all duration-300"
                    style={{ width: `${scanProgress}%` }}
                  />
                </div>
              </div>
            )}

            {/* Summary Stat Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-400 text-[10px] font-mono block">Discovered Assets</span>
                <span className="text-slate-100 font-bold text-lg font-mono tabular-nums mt-0.5 block">
                  {discoveredAssets.length} <span className="text-xs font-normal text-slate-400">Nodes</span>
                </span>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-400 text-[10px] font-mono block">Pending Review Status</span>
                <span className="text-amber-400 font-bold text-lg font-mono tabular-nums mt-0.5 block">
                  {discoveredAssets.filter(a => a.status === 'Pending Review').length} Devices
                </span>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-400 text-[10px] font-mono block">Enrolled in Lifecycle</span>
                <span className="text-emerald-400 font-bold text-lg font-mono tabular-nums mt-0.5 block">
                  {lifecycleAssets.filter(a => a.patchCompliance === 'PENDING_REVIEW').length} Staged
                </span>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-400 text-[10px] font-mono block">Periodic Discovery Mode</span>
                <span className="text-cyan-400 font-bold text-lg font-mono mt-0.5 block flex items-center gap-1.5">
                  <Radio className="w-3.5 h-3.5 animate-pulse text-cyan-400" />
                  {isPeriodicActive ? 'ACTIVE (25s)' : 'PAUSED'}
                </span>
              </div>
            </div>
          </div>

          {/* Discovered Assets Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-bold text-slate-100">
                  Live Network Discovery Stream & Managed Lifecycle Synchronization
                </h2>
              </div>
              <span className="text-xs font-mono text-slate-400">
                {discoveredAssets.length} Target Endpoints Intercepted
              </span>
            </div>

            <div className="overflow-x-auto font-mono text-xs">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                    <th className="py-3 px-4">Endpoint Identity</th>
                    <th className="py-3 px-4">MAC & Hardware Vendor</th>
                    <th className="py-3 px-4">Device Classification</th>
                    <th className="py-3 px-4">SNMP sysDescr / MIB-II String</th>
                    <th className="py-3 px-4">Discovered Subnet</th>
                    <th className="py-3 px-4">Open Ports</th>
                    <th className="py-3 px-4">Enrollment Status</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {discoveredAssets.map((asset) => {
                    const isPending = asset.status === 'Pending Review';
                    const isEnrolled = asset.status === 'Enrolled';
                    const isQuarantined = asset.status === 'Quarantined';

                    return (
                      <tr key={asset.id} className="hover:bg-slate-850/60 transition-colors">
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div>
                            <span className="font-bold text-slate-100 block">{asset.ip}</span>
                            <span className="text-[11px] text-cyan-400">{asset.hostname}</span>
                          </div>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap">
                          <span className="text-slate-300 block">{asset.mac}</span>
                          <span className="text-[10px] text-slate-500">{asset.vendor}</span>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            asset.deviceType === 'Industrial Gateway'
                              ? 'bg-amber-950 text-amber-300 border border-amber-800'
                              : asset.deviceType === 'Rogue Bastion'
                                ? 'bg-red-950 text-red-300 border border-red-800'
                                : 'bg-slate-800 text-slate-300'
                          }`}>
                            {asset.deviceType}
                          </span>
                        </td>

                        <td className="py-3 px-4 text-slate-300 max-w-xs truncate" title={asset.snmpSysDescr}>
                          <span className="text-[11px] text-slate-400 font-sans">{asset.snmpSysDescr}</span>
                        </td>

                        <td className="py-3 px-4 text-slate-400 whitespace-nowrap text-[11px]">
                          {asset.subnet.split(' ')[0]}
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="flex items-center gap-1">
                            {asset.openPorts.map(p => (
                              <span key={p} className="px-1.5 py-0.2 bg-slate-950 text-cyan-400 rounded text-[10px] border border-slate-800">
                                {p}
                              </span>
                            ))}
                          </div>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            isPending
                              ? 'bg-amber-950 text-amber-300 border border-amber-800'
                              : isEnrolled
                                ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                                : 'bg-red-950 text-red-300 border border-red-800'
                          }`}>
                            {asset.status}
                          </span>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            {isPending && (
                              <button
                                type="button"
                                onClick={() => enrollAssetToLifecycle(asset, true)}
                                className="px-2.5 py-1 text-[11px] font-semibold bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 rounded transition-colors flex items-center gap-1"
                                title="Add to Asset Lifecycle Dashboard with 'Pending Review' status"
                              >
                                <Plus className="w-3 h-3" />
                                Enroll to Lifecycle
                              </button>
                            )}

                            {!isQuarantined && (
                              <button
                                type="button"
                                onClick={() => handleQuarantineAsset(asset.id)}
                                className="px-2 py-1 text-[11px] font-semibold bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 rounded transition-colors flex items-center gap-1"
                                title="Quarantine MAC address"
                              >
                                <ShieldBan className="w-3 h-3" />
                                Quarantine
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* DEEP IOT DEVICE FINGERPRINT INSPECTION MODAL */}
      {inspectedFingerprint && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-3xl max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-5 font-mono text-xs">
            {/* Modal Header */}
            <div className="flex items-start justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-cyan-950 border border-cyan-800 text-cyan-400">
                  <Fingerprint className="w-6 h-6 animate-pulse" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-base font-bold text-slate-100 font-sans">
                      IoT / OT Hardware Fingerprint Dossier
                    </h3>
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                      {inspectedFingerprint.fingerprintConfidence}% CONFIDENCE
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 font-sans mt-0.5">
                    Target: <span className="text-cyan-300 font-bold">{inspectedFingerprint.ip}</span> · {inspectedFingerprint.mac} ({inspectedFingerprint.ouiVendor})
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setInspectedFingerprint(null)}
                className="p-1 text-slate-400 hover:text-slate-200 rounded-lg hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* OUI Registry & Classification Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 bg-slate-950 p-4 rounded-xl border border-slate-800">
              <div>
                <span className="text-[10px] text-slate-500 block uppercase">IEEE OUI Prefix</span>
                <span className="font-bold text-cyan-300 text-sm">{inspectedFingerprint.ouiPrefix}</span>
                <span className="text-[10px] text-slate-400 block mt-0.5">{inspectedFingerprint.ouiVendor} ({inspectedFingerprint.ouiCountry})</span>
              </div>

              <div>
                <span className="text-[10px] text-slate-500 block uppercase">Hardware Category</span>
                <span className="font-bold text-amber-300 text-sm">{inspectedFingerprint.hardwareCategory}</span>
                <span className="text-[10px] text-slate-400 block mt-0.5">{inspectedFingerprint.purdueLevel}</span>
              </div>

              <div>
                <span className="text-[10px] text-slate-500 block uppercase">Firmware / OS Attestation</span>
                <span className="font-bold text-emerald-400 text-sm">{inspectedFingerprint.firmwareGuess}</span>
                <span className="text-[10px] text-slate-400 block mt-0.5">Matched via TCP Options Signature</span>
              </div>
            </div>

            {/* Shannon Packet Header Entropy Mathematical Breakdown */}
            <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-cyan-400 flex items-center gap-1.5 font-sans">
                  <Binary className="w-4 h-4" />
                  Packet Header Shannon Entropy Decomposition H(X)
                </span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                  inspectedFingerprint.quarantineRecommended
                    ? 'bg-red-950 text-red-300 border border-red-800'
                    : inspectedFingerprint.packetEntropy.shannonEntropyScore < 3.0
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      : 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                }`}>
                  {inspectedFingerprint.packetEntropy.entropyClassification}
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-black/40 p-3 rounded-lg border border-slate-800/80 text-[11px]">
                <div>
                  <span className="text-slate-500 block text-[10px]">Shannon Entropy Score</span>
                  <span className="font-bold text-cyan-300 text-sm">
                    {inspectedFingerprint.packetEntropy.shannonEntropyScore} bits
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Initial Window Size</span>
                  <span className="font-bold text-slate-200 text-sm">
                    {inspectedFingerprint.packetEntropy.tcpInitialWindowSize} bytes
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">IP Identification (IP ID)</span>
                  <span className="font-bold text-slate-200 text-sm">
                    {inspectedFingerprint.packetEntropy.ipIdRandomness}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Default Kernel TTL</span>
                  <span className="font-bold text-slate-200 text-sm">
                    {inspectedFingerprint.packetEntropy.defaultTtl} hops
                  </span>
                </div>
              </div>

              <div className="text-[11px] text-slate-400 font-sans leading-relaxed">
                {inspectedFingerprint.packetEntropy.shannonEntropyScore < 3.0 ? (
                  <p>
                    <strong className="text-emerald-400">Deterministic Embedded Stack Confirmed:</strong> Extremely low entropy ({inspectedFingerprint.packetEntropy.shannonEntropyScore} bits) and static TCP window size ({inspectedFingerprint.packetEntropy.tcpInitialWindowSize}) definitively identifies non-general-purpose industrial firmware (e.g. Siemens or VxWorks). This device does not run randomized ASLR or variable window buffers.
                  </p>
                ) : inspectedFingerprint.quarantineRecommended ? (
                  <p>
                    <strong className="text-red-400">High Entropy Anomaly Detected ({inspectedFingerprint.packetEntropy.shannonEntropyScore} bits):</strong> Extreme byte distribution randomness indicates encrypted tunneling (WireGuard/TLS) or randomized socket jitter running on an unauthorized Linux SoC hidden in an OT segment.
                  </p>
                ) : (
                  <p>
                    <strong className="text-cyan-400">Standard OS Stack:</strong> Moderate entropy consistent with embedded Windows 10 IoT or commercial Linux HMI running standard network subsystems.
                  </p>
                )}
              </div>
            </div>

            {/* Industrial Protocols Detected */}
            <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-2">
              <span className="text-[10px] text-slate-400 font-bold block uppercase tracking-wider">
                Industrial Protocols & Service Signatures Decoded
              </span>
              <div className="flex flex-wrap gap-2">
                {inspectedFingerprint.detectedIndustrialProtocols.map((proto, idx) => (
                  <div key={idx} className="px-3 py-1 rounded-lg bg-slate-900 border border-slate-800 text-cyan-300 font-mono text-xs flex items-center gap-1.5">
                    <Activity className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{proto}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-between pt-3 border-t border-slate-800">
              <span className="text-[10px] text-slate-500 font-mono">
                Fingerprint ID: {inspectedFingerprint.id}
              </span>
              <div className="flex items-center gap-2">
                {inspectedFingerprint.quarantineRecommended && (
                  <button
                    type="button"
                    onClick={() => {
                      handleQuarantineFingerprint(inspectedFingerprint.id);
                      setInspectedFingerprint(null);
                    }}
                    className="px-4 py-2 text-xs font-bold text-white bg-red-600 hover:bg-red-500 rounded-lg shadow-sm transition-colors font-sans"
                  >
                    Quarantine Device at Layer 2
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => {
                    enrollFingerprintToLifecycle(inspectedFingerprint);
                    setInspectedFingerprint(null);
                  }}
                  className="px-4 py-2 text-xs font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors font-sans"
                >
                  Enroll to Purdue Asset Lifecycle
                </button>

                <button
                  type="button"
                  onClick={() => setInspectedFingerprint(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 rounded-lg font-sans"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
