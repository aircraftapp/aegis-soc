import React, { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Laptop,
  Plus,
  QrCode,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Trash2,
} from 'lucide-react';

type PeerProtocol = 'wireguard_rosenpass' | 'openvpn_dco_pqc';
type EndpointPlatform = 'ios' | 'android' | 'macos' | 'windows' | 'linux';
type KemLevel = 'ML-KEM-1024' | 'ML-KEM-768';

interface ProvisionedPeer {
  id: string;
  label: string;
  email: string;
  protocol: PeerProtocol;
  platform: EndpointPlatform;
  assignedIp: string;
  kem: KemLevel;
  splitTunnel: boolean;
  publicKey: string;
  pqcPsk: string;
  status: 'ACTIVE' | 'REVOKED';
  createdUtc: string;
  configText: string;
}

const PLATFORM_OPTIONS: Array<{
  id: EndpointPlatform;
  label: string;
  kind: 'mobile' | 'desktop';
  clientApp: string;
}> = [
  { id: 'ios', label: 'iOS Mobile', kind: 'mobile', clientApp: 'WireGuard / OpenVPN Connect iOS' },
  { id: 'android', label: 'Android Mobile', kind: 'mobile', clientApp: 'WireGuard / OpenVPN Android' },
  { id: 'macos', label: 'macOS Desktop', kind: 'desktop', clientApp: 'macOS NetworkExtension' },
  { id: 'windows', label: 'Windows 11 Desktop', kind: 'desktop', clientApp: 'WinTun / OpenVPN DCO-Win' },
  { id: 'linux', label: 'Linux Workstation', kind: 'desktop', clientApp: 'wg-quick / systemd-networkd' },
];

function generateRandomBase64Key(byteLen = 32): string {
  const bytes = new Uint8Array(byteLen);
  if (typeof window !== 'undefined' && window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteLen; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  let binary = '';
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary);
}

function buildEndpointConfig(params: {
  protocol: PeerProtocol;
  label: string;
  assignedIp: string;
  splitTunnel: boolean;
  dnsServer: string;
  kem: KemLevel;
  privateKey: string;
  pqcPsk: string;
  gatewayHost: string;
}): string {
  const allowedIps = params.splitTunnel ? '10.40.0.0/16, 10.90.10.0/24, 172.24.35.0/24' : '0.0.0.0/0, ::/0';

  if (params.protocol === 'wireguard_rosenpass') {
    return `[Interface]
# AegisCore Peer: ${params.label} (${params.kem} + Rosenpass PQ PSK)
PrivateKey = ${params.privateKey}
Address = ${params.assignedIp}/32
DNS = ${params.dnsServer}
MTU = 1420

[Peer]
PublicKey = yX9kP2mN7qR4tV8wZ1bC5dF0hJ3lM6nP9rS2uW5xY8A=
PresharedKey = ${params.pqcPsk}
Endpoint = ${params.gatewayHost}:51820
AllowedIPs = ${allowedIps}
PersistentKeepalive = 25`;
  }

  const tlsGroup =
    params.kem === 'ML-KEM-1024'
      ? 'SecP384r1MLKEM1024:X25519MLKEM768'
      : 'X25519MLKEM768:X25519';

  return `# AegisCore OpenVPN 2.6 DCO + OpenSSL 3.5 PQC Profile
# Peer: ${params.label} | Assigned IP: ${params.assignedIp}
client
dev tun
proto udp4
remote ${params.gatewayHost} 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-version-min 1.3
tls-groups ${tlsGroup}
${params.splitTunnel ? 'route-nopull\nroute 10.40.0.0 255.255.0.0\nroute 10.90.10.0 255.255.255.0' : 'redirect-gateway def1 bypass-dhcp'}
dhcp-option DNS ${params.dnsServer}
# Hybrid PQ Pre-Shared Control Key (tls-crypt-v2 seed):
# ${params.pqcPsk.slice(0, 32)}...`;
}

const INITIAL_PEERS: ProvisionedPeer[] = [
  {
    id: 'peer-ciso-ios',
    label: 'CISO iPhone 16 Pro (Paris)',
    email: 'ciso@aegiscore.eu',
    protocol: 'wireguard_rosenpass',
    platform: 'ios',
    assignedIp: '10.88.42.11',
    kem: 'ML-KEM-1024',
    splitTunnel: false,
    publicKey: 'K7mP3qR9tV2wZ5bC8dF1hJ4lM7nP0rS3uW6xY9aB2cE=',
    pqcPsk: 'Q9sT2vX5zB8eH1kN4pR7uW0yA3dG6jM9nQ2tV5wZ8cF=',
    status: 'ACTIVE',
    createdUtc: '18:30:12 UTC',
    configText: buildEndpointConfig({
      protocol: 'wireguard_rosenpass',
      label: 'CISO iPhone 16 Pro (Paris)',
      assignedIp: '10.88.42.11',
      splitTunnel: false,
      dnsServer: '10.40.0.53',
      kem: 'ML-KEM-1024',
      privateKey: 'mL4pR7tW0yZ3cF6iJ9lM2oP5rS8uV1xY4aB7dE0gH3k=',
      pqcPsk: 'Q9sT2vX5zB8eH1kN4pR7uW0yA3dG6jM9nQ2tV5wZ8cF=',
      gatewayHost: 'vpn-par01.aegiscore.eu',
    }),
  },
  {
    id: 'peer-soc-mac',
    label: 'Tier-3 SOC MacBook Pro (Brussels)',
    email: 'soc-lead@aegiscore.eu',
    protocol: 'openvpn_dco_pqc',
    platform: 'macos',
    assignedIp: '10.88.42.12',
    kem: 'ML-KEM-768',
    splitTunnel: true,
    publicKey: 'OpenSSL-3.5-ML-DSA-65-CN=soc-lead.aegiscore.eu',
    pqcPsk: 'W2zC5eH8kN1pS4vX7yA0dG3jM6nQ9tW2zB5eH8kN1pR=',
    status: 'ACTIVE',
    createdUtc: '18:44:05 UTC',
    configText: buildEndpointConfig({
      protocol: 'openvpn_dco_pqc',
      label: 'Tier-3 SOC MacBook Pro (Brussels)',
      assignedIp: '10.88.42.12',
      splitTunnel: true,
      dnsServer: '10.40.0.53',
      kem: 'ML-KEM-768',
      privateKey: 'unused-for-ovpn',
      pqcPsk: 'W2zC5eH8kN1pS4vX7yA0dG3jM6nQ9tW2zB5eH8kN1pR=',
      gatewayHost: 'vpn-par01.aegiscore.eu',
    }),
  },
];

export const VpnPeerProvisioningQrPanel: React.FC = () => {
  const [protocol, setProtocol] = useState<PeerProtocol>('wireguard_rosenpass');
  const [platform, setPlatform] = useState<EndpointPlatform>('ios');
  const [peerLabel, setPeerLabel] = useState('SOC Analyst Mobile (iPhone / Android)');
  const [peerEmail, setPeerEmail] = useState('analyst.eu@aegiscore.eu');
  const [assignedIp, setAssignedIp] = useState('10.88.42.14');
  const [dnsServer, setDnsServer] = useState('10.40.0.53');
  const [gatewayHost, setGatewayHost] = useState('vpn-par01.aegiscore.eu');
  const [kem, setKem] = useState<KemLevel>('ML-KEM-1024');
  const [splitTunnel, setSplitTunnel] = useState<boolean>(false);

  const [ephemeralPrivKey, setEphemeralPrivKey] = useState<string>(() => generateRandomBase64Key(32));
  const [ephemeralPubKey, setEphemeralPubKey] = useState<string>(() => generateRandomBase64Key(32));
  const [ephemeralPqcPsk, setEphemeralPqcPsk] = useState<string>(() => generateRandomBase64Key(32));

  const [peers, setPeers] = useState<ProvisionedPeer[]>(INITIAL_PEERS);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [activePreviewPeerId, setActivePreviewPeerId] = useState<string | null>(null);

  const liveDraftConfig = useMemo(
    () =>
      buildEndpointConfig({
        protocol,
        label: peerLabel.trim() || 'AegisCore Endpoint',
        assignedIp: assignedIp.trim() || '10.88.42.14',
        splitTunnel,
        dnsServer: dnsServer.trim() || '10.40.0.53',
        kem,
        privateKey: ephemeralPrivKey,
        pqcPsk: ephemeralPqcPsk,
        gatewayHost: gatewayHost.trim() || 'vpn-par01.aegiscore.eu',
      }),
    [protocol, peerLabel, assignedIp, splitTunnel, dnsServer, kem, ephemeralPrivKey, ephemeralPqcPsk, gatewayHost]
  );

  const inspectedPeer = useMemo(
    () => (activePreviewPeerId ? peers.find((p) => p.id === activePreviewPeerId) ?? null : null),
    [activePreviewPeerId, peers]
  );

  const activeConfigText = inspectedPeer ? inspectedPeer.configText : liveDraftConfig;
  const activeProtocol = inspectedPeer ? inspectedPeer.protocol : protocol;
  const activeLabel = inspectedPeer ? inspectedPeer.label : peerLabel;

  useEffect(() => {
    let cancelled = false;
    void QRCode.toDataURL(activeConfigText, {
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 240,
      color: {
        dark: '#090e1a',
        light: '#ffffff',
      },
    })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl('');
      });
    return () => {
      cancelled = true;
    };
  }, [activeConfigText]);

  const handleRegenerateKeys = () => {
    setActivePreviewPeerId(null);
    setEphemeralPrivKey(generateRandomBase64Key(32));
    setEphemeralPubKey(generateRandomBase64Key(32));
    setEphemeralPqcPsk(generateRandomBase64Key(32));
  };

  const handleRegisterPeer = (e: React.FormEvent) => {
    e.preventDefault();
    const nextOctet = 15 + peers.length;
    const newPeer: ProvisionedPeer = {
      id: `peer-${Date.now().toString().slice(-4)}`,
      label: peerLabel.trim() || 'AegisCore Endpoint',
      email: peerEmail.trim() || 'operator@aegiscore.eu',
      protocol,
      platform,
      assignedIp: assignedIp.trim() || `10.88.42.${nextOctet}`,
      kem,
      splitTunnel,
      publicKey:
        protocol === 'wireguard_rosenpass'
          ? ephemeralPubKey
          : `OpenSSL-3.5-ML-DSA-65-CN=${peerEmail.trim() || 'peer'}`,
      pqcPsk: ephemeralPqcPsk,
      status: 'ACTIVE',
      createdUtc: `${new Date().toISOString().slice(11, 19)} UTC`,
      configText: liveDraftConfig,
    };

    setPeers((prev) => [newPeer, ...prev]);
    setActivePreviewPeerId(newPeer.id);
    setAssignedIp(`10.88.42.${nextOctet + 1}`);
    setEphemeralPrivKey(generateRandomBase64Key(32));
    setEphemeralPubKey(generateRandomBase64Key(32));
    setEphemeralPqcPsk(generateRandomBase64Key(32));
  };

  const handleDownloadConfig = () => {
    const ext = activeProtocol === 'wireguard_rosenpass' ? 'conf' : 'ovpn';
    const slug = activeLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 32);
    const blob = new Blob([activeConfigText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-${slug}.${ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleDownloadQrPng = () => {
    if (!qrDataUrl) return;
    const slug = activeLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 32);
    const a = document.createElement('a');
    a.href = qrDataUrl;
    a.download = `aegiscore-${slug}-qr.png`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/55 overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
            <QrCode className="w-3.5 h-3.5" />
            <span>Zero-Touch Mobile &amp; Desktop Endpoint Onboarding · Real Scannable QR</span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            OpenVPN &amp; WireGuard Peer Provisioner (QR Code + Config Export)
          </h2>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setActivePreviewPeerId(null);
              setProtocol('wireguard_rosenpass');
            }}
            className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
              protocol === 'wireguard_rosenpass'
                ? 'bg-cyan-400 text-slate-950'
                : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
            }`}
          >
            WireGuard + Rosenpass
          </button>
          <button
            type="button"
            onClick={() => {
              setActivePreviewPeerId(null);
              setProtocol('openvpn_dco_pqc');
            }}
            className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
              protocol === 'openvpn_dco_pqc'
                ? 'bg-cyan-400 text-slate-950'
                : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
            }`}
          >
            OpenVPN 2.6 DCO + OQS
          </button>
        </div>
      </div>

      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Interactive Endpoint Form */}
        <form onSubmit={handleRegisterPeer} className="lg:col-span-7 space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300 block">
              Target Endpoint Platform (Mobile &amp; Desktop)
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              {PLATFORM_OPTIONS.map((opt) => {
                const Icon = opt.kind === 'mobile' ? Smartphone : Laptop;
                const isSelected = platform === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setActivePreviewPeerId(null);
                      setPlatform(opt.id);
                    }}
                    className={`flex flex-col items-center justify-center gap-1 p-2.5 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                      isSelected
                        ? 'border-cyan-400 bg-cyan-950/35 text-cyan-200'
                        : 'border-slate-800 bg-slate-950/70 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span className="text-center leading-tight">{opt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-400 block">Peer Device Label</label>
              <input
                type="text"
                value={peerLabel}
                onChange={(e) => {
                  setActivePreviewPeerId(null);
                  setPeerLabel(e.target.value);
                }}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-400 block">Operator Identity / Email</label>
              <input
                type="email"
                value={peerEmail}
                onChange={(e) => setPeerEmail(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-400 block">Assigned Tunnel IP</label>
              <input
                type="text"
                value={assignedIp}
                onChange={(e) => {
                  setActivePreviewPeerId(null);
                  setAssignedIp(e.target.value);
                }}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-400 block">Sovereign Gateway</label>
              <input
                type="text"
                value={gatewayHost}
                onChange={(e) => {
                  setActivePreviewPeerId(null);
                  setGatewayHost(e.target.value);
                }}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-400 block">PQC Hybrid KEM</label>
              <select
                value={kem}
                onChange={(e) => {
                  setActivePreviewPeerId(null);
                  setKem(e.target.value as KemLevel);
                }}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="ML-KEM-1024">ML-KEM-1024 (Cat-5)</option>
                <option value="ML-KEM-768">ML-KEM-768 (Cat-3)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center pt-1">
            <div className="space-y-1">
              <label className="text-[11px] font-medium text-slate-400 block">Internal Sovereign DNS</label>
              <input
                type="text"
                value={dnsServer}
                onChange={(e) => {
                  setActivePreviewPeerId(null);
                  setDnsServer(e.target.value);
                }}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 pt-4 cursor-pointer">
              <input
                type="checkbox"
                checked={splitTunnel}
                onChange={(e) => {
                  setActivePreviewPeerId(null);
                  setSplitTunnel(e.target.checked);
                }}
                className="rounded border-slate-700 bg-slate-950 text-cyan-400"
              />
              <span>Split-Tunnel (Corporate &amp; OT CIDRs only)</span>
            </label>
          </div>

          {/* Ephemeral Keys Bar */}
          <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <div className="space-y-0.5 truncate max-w-md">
              <div className="text-slate-400 truncate">
                <KeyRound className="w-3 h-3 inline mr-1 text-purple-400" />
                PQ PSK / Seed: <span className="text-emerald-400">{ephemeralPqcPsk.slice(0, 26)}...</span>
              </div>
              <div className="text-slate-500 truncate">
                Peer PubKey: <span className="text-cyan-300">{ephemeralPubKey.slice(0, 26)}...</span>
              </div>
            </div>
            <button
              type="button"
              onClick={handleRegenerateKeys}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-slate-700 hover:border-cyan-500/60 text-slate-200 cursor-pointer"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Rotate Keys</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Provision &amp; Register Peer</span>
            </button>
            <button
              type="button"
              onClick={handleDownloadConfig}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-200 border border-slate-700 hover:border-cyan-500/60 rounded-lg cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download {activeProtocol === 'wireguard_rosenpass' ? '.conf' : '.ovpn'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(activeConfigText);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1800);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 hover:text-cyan-300 cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy Config'}</span>
            </button>
          </div>
        </form>

        {/* Right: Real Scannable QR Code + Live Config Preview */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-950/85 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-xs font-bold text-slate-100">
                {inspectedPeer ? `Registered: ${inspectedPeer.label}` : 'Live Endpoint QR Provisioning'}
              </div>
              <div className="text-[11px] font-mono text-cyan-400">
                {activeProtocol === 'wireguard_rosenpass'
                  ? 'Scan with WireGuard iOS / Android'
                  : 'Scan / Import into OpenVPN Connect'}
              </div>
            </div>
            <button
              type="button"
              onClick={handleDownloadQrPng}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-700 hover:border-cyan-400 text-[11px] font-semibold text-slate-200 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>QR PNG</span>
            </button>
          </div>

          <div className="flex flex-col items-center justify-center py-3">
            {qrDataUrl ? (
              <div className="p-3 rounded-xl bg-white shadow-lg shadow-black/40">
                <img
                  src={qrDataUrl}
                  alt={`Scannable QR code for ${activeLabel}`}
                  className="w-48 h-48 block"
                />
              </div>
            ) : (
              <div className="w-48 h-48 rounded-xl border border-slate-800 bg-slate-900 flex items-center justify-center text-xs text-slate-500">
                Generating QR...
              </div>
            )}
            <div className="mt-2.5 text-[11px] font-mono text-slate-400 text-center">
              ISO/IEC 18004 QR · {activeConfigText.length} bytes · {kem} Ready
            </div>
          </div>

          <pre className="p-3 rounded-lg bg-[#050811] border border-slate-800 text-[10.5px] font-mono text-slate-300 overflow-x-auto max-h-40 leading-relaxed">
            {activeConfigText}
          </pre>
        </div>
      </div>

      {/* Registered Mobile & Desktop Peers Table */}
      <div className="border-t border-slate-800 px-5 py-4 space-y-3">
        <div className="flex items-center justify-between text-xs">
          <span className="font-bold text-slate-200">
            Provisioned Mobile &amp; Desktop Peers ({peers.filter((p) => p.status === 'ACTIVE').length} Active)
          </span>
          <span className="font-mono text-slate-500">Click Show QR to display any endpoint</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3 font-semibold">Endpoint &amp; Identity</th>
                <th className="py-2 px-3 font-semibold">Protocol</th>
                <th className="py-2 px-3 font-semibold">Tunnel IP</th>
                <th className="py-2 px-3 font-semibold">PQC KEM</th>
                <th className="py-2 px-3 font-semibold">Status</th>
                <th className="py-2 pl-3 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {peers.map((peer) => (
                <tr key={peer.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-2.5 pr-3">
                    <div className="font-semibold text-slate-100">{peer.label}</div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {peer.email} · {peer.platform.toUpperCase()}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-cyan-300">
                    {peer.protocol === 'wireguard_rosenpass' ? 'WireGuard + Rosenpass' : 'OpenVPN DCO'}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-200 tabular-nums">{peer.assignedIp}</td>
                  <td className="py-2.5 px-3 font-mono text-purple-300">{peer.kem}</td>
                  <td className="py-2.5 px-3 font-mono">
                    {peer.status === 'ACTIVE' ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>ACTIVE</span>
                      </span>
                    ) : (
                      <span className="text-rose-400">REVOKED</span>
                    )}
                  </td>
                  <td className="py-2.5 pl-3 text-right space-x-2 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => setActivePreviewPeerId(peer.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-400 hover:text-slate-950 text-cyan-300 text-[11px] font-semibold cursor-pointer"
                    >
                      <QrCode className="w-3 h-3" />
                      <span>Show QR</span>
                    </button>
                    {peer.status === 'ACTIVE' && (
                      <button
                        type="button"
                        onClick={() =>
                          setPeers((prev) =>
                            prev.map((item) =>
                              item.id === peer.id ? { ...item, status: 'REVOKED' } : item
                            )
                          )
                        }
                        className="inline-flex items-center gap-1 px-2 py-1 rounded text-rose-400 hover:bg-rose-950/60 text-[11px] cursor-pointer"
                        title="Revoke peer access"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>Revoke</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
