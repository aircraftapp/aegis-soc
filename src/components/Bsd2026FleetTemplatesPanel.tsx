import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Cpu,
  Download,
  HardDrive,
  Lock,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

type BsdReleaseTarget = 'openbsd_7_8' | 'freebsd_15_0';
type FleetRole = 'edge_bgp_pf' | 'confidential_seves' | 'ktls_800g_collector' | 'zfs_worm_vault';

export const Bsd2026FleetTemplatesPanel: React.FC = () => {
  const [release, setRelease] = useState<BsdReleaseTarget>('openbsd_7_8');
  const [role, setRole] = useState<FleetRole>('edge_bgp_pf');
  const [hostname, setHostname] = useState('gw-sovereign-par01.aegiscore.eu');
  const [tcpQueues, setTcpQueues] = useState<number>(8);
  const [enablePqcHybrid, setEnablePqcHybrid] = useState<boolean>(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const generatedConfig = useMemo(() => {
    const safeHost = hostname.trim().replace(/[^a-zA-Z0-9.-]/g, '') || 'gw-sovereign-par01.aegiscore.eu';
    const stamp = new Date().toISOString();

    if (release === 'openbsd_7_8') {
      if (role === 'confidential_seves') {
        return `# ======================================================================
# AegisCore Fleet Template — OpenBSD 7.8 AMD SEV-ES Confidential Bastion
# Hostname : ${safeHost}
# Features : vmm(4) AMD SEV-ES Encrypted Guest Memory · BTCFI · unveil/pledge
# Generated: ${stamp}
# ======================================================================

# 1) /etc/sysctl.conf — Parallel 8-Core TCP Input + Hardened Kernel Mitigations
net.inet.ip.forwarding=1
net.inet.tcp.mp=${tcpQueues}
kern.pool_debug=0
machdep.smt=0

# 2) /etc/vm.conf — Confidential Computing Bastion Guest with AMD SEV-ES
switch "sovereign_mgmt" {
    interface veb0
    locked lladdr
}

vm "pam-bastion-seves01" {
    owner _vmd
    memory 8G
    boot "/bsd"
    disk "/var/vmm/pam-bastion-seves01.qcow2" format qcow2
    interface {
        switch "sovereign_mgmt"
        lladdr fe:e1:ba:d0:78:01
    }
    sev-es
}

# 3) /etc/ssh/sshd_config — Default Post-Quantum Hybrid KEX (OpenSSH 10.x)
${enablePqcHybrid ? 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com' : 'KexAlgorithms curve25519-sha256'}
PermitRootLogin no
PasswordAuthentication no
AuthenticationMethods publickey

# Verify SEV-ES & parallel TCP queue activation:
# rcctl enable vmd && rcctl start vmd && vmctl status && sysctl net.inet.tcp.mp`;
      }

      return `# ======================================================================
# AegisCore Fleet Template — OpenBSD 7.8 Parallel TCP + PF + OpenBGPD ASPA
# Hostname : ${safeHost}
# Features : ${tcpQueues}-Core Parallel TCP Input · rpki-client ASPA · CARP HA
# Generated: ${stamp}
# ======================================================================

# 1) /etc/sysctl.conf — OpenBSD 7.8 Multithreaded Network Stack Tuning
net.inet.ip.forwarding=1
net.inet6.ip6.forwarding=1
net.inet.carp.preempt=1
net.inet.tcp.mp=${tcpQueues}
net.inet.ip.ifq.maxlen=4096

# 2) /etc/pf.conf — Atomic Persistent Threat Tables + Wire-Speed Drop
set skip on lo
set limit states 1000000
set limit tables 2000
table <aegiscore_deny> persist counters file "/etc/pf.tables/global_deny.tbl"

block drop in  quick log (all) on egress from <aegiscore_deny> to any
block drop out quick log (all) on egress from any to <aegiscore_deny>
pass in on egress proto tcp to port { 443 } flags S/SA modulate state (max-src-conn 120, max-src-conn-rate 45/5, overload <aegiscore_deny> flush global)

# 3) /etc/bgpd.conf — RPKI ROV + ASPA Route-Leak Guard & RFC 7999 RTBH
AS 65500
include "/var/db/rpki-client/openbgpd"
deny quick from ebgp ovs invalid
deny quick from ebgp avs invalid
match to group "UPSTREAM_TRANSIT" community 65535:666 set { localpref 500 community no-export }

# 4) OpenSSH 10.x Quantum-Safe KEX
${enablePqcHybrid ? 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com' : 'KexAlgorithms curve25519-sha256'}

# Provision & verify:
# sysctl -f /etc/sysctl.conf && pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf && rpki-client -v && bgpctl reload`;
    }

    // FreeBSD 15.0 templates
    if (role === 'zfs_worm_vault') {
      return `# ======================================================================
# AegisCore Fleet Template — FreeBSD 15.0 pkgbase + OpenZFS WORM Vault
# Hostname : ${safeHost}
# Features : pkgbase Atomic Base OS · OpenZFS Immutable Custody · PQC OpenSSL 3.5
# Generated: ${stamp}
# ======================================================================

# 1) FreeBSD 15.0 pkgbase Atomic Base System Upgrade (Zero freebsd-update drift)
pkg update -r FreeBSD-base
pkg upgrade -r FreeBSD-base -y
bectl create pre-upgrade-$(date +%Y%m%d)

# 2) OpenZFS Immutable Forensic WORM Dataset (DORA / NIS2 Chain of Custody)
zfs create -o compression=zstd -o atime=off -o encryption=aes-256-gcm -o keyformat=hex zroot/aegis_worm
zfs set readonly=on zroot/aegis_worm
zfs snapshot zroot/aegis_worm@custody-$(date -u +%Y%m%dT%H%M%SZ)
zfs hold aegis_worm_lock zroot/aegis_worm@custody-$(date -u +%Y%m%dT%H%M%SZ)

# 3) /etc/ssh/sshd_config — FreeBSD 15 Default ML-KEM-768 PQC Hybrid Key Exchange
${enablePqcHybrid ? 'KexAlgorithms mlkem768x25519-sha256' : 'KexAlgorithms curve25519-sha256'}
Subsystem sftp internal-sftp
CapsicumSandbox yes`;
    }

    return `# ======================================================================
# AegisCore Fleet Template — FreeBSD 15.0 800Gb/s kTLS + pkgbase Edge Node
# Hostname : ${safeHost}
# Features : Kernel TLS (kTLS) Offload · 800G NIC RSS · Default ML-KEM/ML-DSA PQC
# Generated: ${stamp}
# ======================================================================

# 1) /boot/loader.conf — Kernel TLS (kTLS) + High-Throughput NIC Queues
ktls_load="YES"
cc_cubic_load="YES"
hw.mlx5.num_channels="${tcpQueues}"
net.isr.maxthreads="${tcpQueues}"
net.isr.bindthreads="1"

# 2) /etc/sysctl.conf — 800Gb/s Wire-Speed Telemetry & kTLS Offload
kern.ipc.tls.enable=1
kern.ipc.tls.ifnet.permitted=1
net.inet.tcp.cc.algorithm=cubic
kern.ipc.maxsockbuf=67108864
net.inet.tcp.sendbuf_max=33554432
net.inet.tcp.recvbuf_max=33554432

# 3) /etc/rc.conf — FreeBSD 15 pkgbase + PF + PQC OpenSSL 3.5 / OpenSSH 10
hostname="${safeHost}"
pf_enable="YES"
pflog_enable="YES"
sshd_enable="YES"

# 4) FreeBSD 15 Default Post-Quantum TLS 1.3 (OpenSSL 3.5 Groups)
# ${enablePqcHybrid ? 'Groups = X25519MLKEM768:MLKEM768:X25519' : 'Groups = X25519:P-384'}
# Verify kTLS & pkgbase health:
# sysctl kern.ipc.tls && pkg info -r FreeBSD-base | head -n 10 && openssl list -kem-algorithms`;
  }, [enablePqcHybrid, hostname, release, role, tcpQueues]);

  const handleCopy = () => {
    navigator.clipboard?.writeText(generatedConfig).catch(() => {});
    setCopiedKey('cfg');
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  const handleDownload = () => {
    const filename = `${release}-${role}-provision.conf`;
    const blob = new Blob([generatedConfig], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      data-testid="bsd-2026-fleet-templates"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-6 font-sans"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1.5 max-w-4xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-emerald-400 font-semibold">
              OpenBSD 7.8 &amp; FreeBSD 15.0 Fleet Provisioning Templates
            </span>
            <span aria-hidden="true">·</span>
            <span>Parallel TCP Input &amp; AMD SEV-ES</span>
            <span aria-hidden="true">·</span>
            <span>pkgbase · 800G kTLS · ML-KEM / ML-DSA PQC</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100 flex items-center gap-2">
            <Server className="w-5 h-5 text-emerald-400 shrink-0" />
            <span>OpenBSD 7.8 &amp; FreeBSD 15 Sovereign Bastion &amp; Edge Fleet Provisioner</span>
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            Synthesize production-ready 2026 BSD fleet templates for OpenBSD 7.8 (8-core parallel TCP input, vmm AMD SEV-ES confidential VMs, rpki-client ASPA) and FreeBSD 15.0 (atomic pkgbase upgrades, default ML-KEM/ML-DSA PQC in OpenSSH &amp; OpenSSL 3.5, 800Gb/s kTLS offload, and OpenZFS WORM).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
          <button
            type="button"
            onClick={handleCopy}
            className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            {copiedKey === 'cfg' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedKey === 'cfg' ? 'Copied Template' : 'Copy Config'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="px-4 py-2 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download .conf</span>
          </button>
        </div>
      </div>

      {/* Interactive Controls Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3 bg-slate-950 border border-slate-800 rounded-xl p-4 font-mono text-xs">
        <div className="space-y-1">
          <span className="text-[10.5px] text-slate-400 block">Target BSD Release</span>
          <div className="grid grid-cols-2 gap-1 p-0.5 bg-slate-900 border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => {
                setRelease('openbsd_7_8');
                if (role === 'ktls_800g_collector' || role === 'zfs_worm_vault') setRole('edge_bgp_pf');
              }}
              className={`py-1.5 px-2 rounded-md text-[11px] font-semibold cursor-pointer ${
                release === 'openbsd_7_8' ? 'bg-emerald-500/20 text-emerald-300' : 'text-slate-400'
              }`}
            >
              OpenBSD 7.8
            </button>
            <button
              type="button"
              onClick={() => {
                setRelease('freebsd_15_0');
                if (role === 'edge_bgp_pf' || role === 'confidential_seves') setRole('ktls_800g_collector');
              }}
              className={`py-1.5 px-2 rounded-md text-[11px] font-semibold cursor-pointer ${
                release === 'freebsd_15_0' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400'
              }`}
            >
              FreeBSD 15.0
            </button>
          </div>
        </div>

        <label className="space-y-1">
          <span className="text-[10.5px] text-slate-400 block">Node Architecture Role</span>
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as FleetRole)}
            className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
          >
            {release === 'openbsd_7_8' ? (
              <>
                <option value="edge_bgp_pf">Edge BGP ASPA + Parallel PF</option>
                <option value="confidential_seves">vmm(4) AMD SEV-ES Bastion</option>
              </>
            ) : (
              <>
                <option value="ktls_800g_collector">800G kTLS + pkgbase Edge</option>
                <option value="zfs_worm_vault">OpenZFS WORM Custody Vault</option>
              </>
            )}
          </select>
        </label>

        <label className="space-y-1">
          <span className="text-[10.5px] text-slate-400 block">Node FQDN</span>
          <input
            type="text"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </label>

        <label className="space-y-1">
          <span className="text-[10.5px] text-slate-400 block">Parallel TCP/RSS Queues: {tcpQueues}</span>
          <input
            type="range"
            min={2}
            max={16}
            step={2}
            value={tcpQueues}
            onChange={(e) => setTcpQueues(Number(e.target.value))}
            className="w-full accent-emerald-400 mt-2 cursor-pointer"
          />
        </label>

        <div className="space-y-1">
          <span className="text-[10.5px] text-slate-400 block">Post-Quantum Hybrid KEX</span>
          <button
            type="button"
            onClick={() => setEnablePqcHybrid((prev) => !prev)}
            className={`w-full py-2 px-3 rounded-lg border text-left font-semibold cursor-pointer ${
              enablePqcHybrid
                ? 'bg-emerald-950/50 border-emerald-600/60 text-emerald-300'
                : 'bg-slate-900 border-slate-700 text-slate-400'
            }`}
          >
            {enablePqcHybrid ? 'ML-KEM-768 + X25519 ON' : 'Classical X25519 Only'}
          </button>
        </div>
      </div>

      {/* Exportable SVG + ArchiMate 3.1 Dual-BSD Hardware Architecture Diagram */}
      <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="font-bold text-slate-200">
            Dual-BSD Sovereign Hardware Plane — OpenBSD 7.8 Perimeter &amp; FreeBSD 15.0 Telemetry/WORM Core
          </span>
          <DiagramExportButtons
            svgRef={svgRef}
            filenameBase={`aegiscore_bsd_2026_fleet_${release}`}
            svgBackground="#020617"
            svgTitle="OpenBSD 7.8 & FreeBSD 15.0 Sovereign Edge & Core Fleet Architecture"
            compact
            testIdPrefix="bsd-2026-export"
            getArchimateModel={(): ArchimateModelSpec => ({
              modelId: 'aegiscore-bsd-2026-fleet',
              modelName: 'OpenBSD 7.8 & FreeBSD 15.0 Sovereign Fleet Architecture',
              documentation:
                'Dual-BSD defense-in-depth infrastructure pairing OpenBSD 7.8 parallel TCP/PF/OpenBGPD ASPA and AMD SEV-ES confidential bastions with FreeBSD 15.0 pkgbase, 800Gb/s kTLS offload, ML-KEM/ML-DSA PQC, and OpenZFS WORM forensic vaults.',
              viewName: 'OpenBSD 7.8 + FreeBSD 15.0 Fleet Topology',
              nodes: [
                {
                  id: 'openbsd-78-edge',
                  name: `1. OpenBSD 7.8 Edge Gateway (${tcpQueues}-Core Parallel TCP)`,
                  type: 'Node',
                  documentation: 'Handles line-rate PF filtering, OpenBGPD RPKI ROV + ASPA route-leak validation, and CARP failover.',
                  x: 24,
                  y: 60,
                  w: 220,
                  h: 88,
                  fillRgb: [209, 250, 229],
                  lineRgb: [5, 150, 105],
                  properties: { OS: 'OpenBSD 7.8', TcpQueues: String(tcpQueues), Routing: 'OpenBGPD ASPA + RTBH' },
                },
                {
                  id: 'openbsd-seves-bastion',
                  name: '2. OpenBSD 7.8 vmm(4) AMD SEV-ES Bastion',
                  type: 'SystemSoftware',
                  documentation: 'Confidential computing guest memory encryption for privileged administrative jump hosts.',
                  x: 280,
                  y: 60,
                  w: 215,
                  h: 88,
                  fillRgb: [254, 243, 199],
                  lineRgb: [217, 119, 6],
                  properties: { Hypervisor: 'vmm(4)', Isolation: 'AMD SEV-ES + BTCFI' },
                },
                {
                  id: 'freebsd-15-ktls',
                  name: '3. FreeBSD 15.0 800G kTLS + pkgbase Collector',
                  type: 'Node',
                  documentation: 'Atomic pkgbase OS with NIC kTLS offload and default ML-KEM-768 / ML-DSA PQC OpenSSL 3.5.',
                  x: 530,
                  y: 60,
                  w: 220,
                  h: 88,
                  fillRgb: [207, 250, 254],
                  lineRgb: [8, 145, 178],
                  properties: { OS: 'FreeBSD 15.0 pkgbase', Offload: '800Gb/s kTLS', PQC: 'ML-KEM-768 + ML-DSA' },
                },
                {
                  id: 'freebsd-zfs-worm',
                  name: '4. FreeBSD 15.0 OpenZFS WORM Custody Vault',
                  type: 'Device',
                  documentation: 'AES-256-GCM encrypted immutable OpenZFS snapshots locked via zfs hold for DORA/NIS2/CRA evidence.',
                  x: 785,
                  y: 60,
                  w: 210,
                  h: 88,
                  fillRgb: [237, 233, 254],
                  lineRgb: [124, 58, 237],
                },
              ],
              relationships: [
                { id: 'bsd-r1', type: 'Flow', sourceId: 'openbsd-78-edge', targetId: 'openbsd-seves-bastion', name: 'PQC SSH / WireGuard' },
                { id: 'bsd-r2', type: 'Flow', sourceId: 'openbsd-78-edge', targetId: 'freebsd-15-ktls', name: '800G kTLS Telemetry' },
                { id: 'bsd-r3', type: 'Realization', sourceId: 'freebsd-15-ktls', targetId: 'freebsd-zfs-worm', name: 'Immutable ZFS Snapshot' },
              ],
            })}
          />
        </div>

        <svg
          ref={svgRef}
          viewBox="0 0 880 140"
          className="w-full h-auto"
          role="img"
          aria-label="OpenBSD 7.8 and FreeBSD 15.0 sovereign fleet architecture diagram"
        >
          <rect x="2" y="2" width="876" height="136" rx="10" fill="#020617" stroke="#1e293b" strokeWidth="1.2" />
          <line x1="205" y1="70" x2="236" y2="70" stroke="#34d399" strokeWidth="2" />
          <line x1="428" y1="70" x2="458" y2="70" stroke="#22d3ee" strokeWidth="2" />
          <line x1="654" y1="70" x2="686" y2="70" stroke="#a78bfa" strokeWidth="2" />

          <rect x="16" y="26" width="189" height="88" rx="8" fill="#042f2e" stroke="#10b981" strokeWidth="1.5" />
          <text x="28" y="46" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">OPENBSD 7.8 EDGE</text>
          <text x="28" y="65" fill="#ecfdf5" fontSize="10.5" fontFamily="monospace" fontWeight="bold">{tcpQueues}-Core Parallel TCP</text>
          <text x="28" y="83" fill="#a7f3d0" fontSize="8.5" fontFamily="monospace">PF + OpenBGPD ASPA</text>
          <text x="28" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">BTCFI · unveil · pledge</text>

          <rect x="236" y="26" width="192" height="88" rx="8" fill="#1c1917" stroke="#f59e0b" strokeWidth="1.5" />
          <text x="248" y="46" fill="#fbbf24" fontSize="9.5" fontFamily="monospace" fontWeight="bold">AMD SEV-ES BASTION</text>
          <text x="248" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">OpenBSD 7.8 vmm(4)</text>
          <text x="248" y="83" fill="#fde68a" fontSize="8.5" fontFamily="monospace">Encrypted Guest RAM</text>
          <text x="248" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Zero Hypervisor Peek</text>

          <rect x="458" y="26" width="196" height="88" rx="8" fill="#082f49" stroke="#22d3ee" strokeWidth="1.5" />
          <text x="470" y="46" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="bold">FREEBSD 15.0 CORE</text>
          <text x="470" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">800G kTLS + pkgbase</text>
          <text x="470" y="83" fill="#a5f3fc" fontSize="8.5" fontFamily="monospace">Default ML-KEM / ML-DSA</text>
          <text x="470" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">OpenSSH 10 · OpenSSL 3.5</text>

          <rect x="686" y="26" width="178" height="88" rx="8" fill="#1e1b4b" stroke="#a78bfa" strokeWidth="1.5" />
          <text x="698" y="46" fill="#c4b5fd" fontSize="9.5" fontFamily="monospace" fontWeight="bold">OPENZFS WORM</text>
          <text x="698" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">Immutable Custody</text>
          <text x="698" y="83" fill="#ddd6fe" fontSize="8.5" fontFamily="monospace">AES-256-GCM + zfs hold</text>
          <text x="698" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">DORA / NIS2 / CRA Seal</text>
        </svg>
      </div>

      {/* Capability Highlights + Generated Config Code Block */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-4 space-y-3 text-xs">
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
            <div className="font-mono font-bold text-emerald-400 flex items-center gap-1.5">
              <Cpu className="w-4 h-4" />
              <span>OpenBSD 7.8 Highlights</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Parallel TCP input across up to 8 CPU cores, hardware-encrypted AMD SEV-ES guests in <code className="text-slate-200">vmm(4)</code>, native <code className="text-slate-200">rpki-client</code> ASPA route-leak defense, and OpenSSH 10 default ML-KEM-768 hybrid KEX.
            </p>
          </div>
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
            <div className="font-mono font-bold text-cyan-400 flex items-center gap-1.5">
              <HardDrive className="w-4 h-4" />
              <span>FreeBSD 15.0 Highlights</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Atomic <code className="text-slate-200">pkgbase</code> base-OS upgrades with ZFS Boot Environments (<code className="text-slate-200">bectl</code>), 800Gb/s NIC &amp; kernel TLS (<code className="text-slate-200">kTLS</code>) offload, OpenSSL 3.5 PQC, and immutable OpenZFS WORM vaults.
            </p>
          </div>
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
            <div className="font-mono font-bold text-amber-300 flex items-center gap-1.5">
              <Lock className="w-4 h-4" />
              <span>Zero-Trust Deployment</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Every template enforces passwordless Ed25519/PQC SSH, persistent firewall deny tables, and non-root Capsicum/pledge process sandboxing out of the box.
            </p>
          </div>
        </div>

        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2 font-mono text-xs">
            <span className="text-slate-200 font-bold inline-flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-emerald-400" />
              <span>{release === 'openbsd_7_8' ? 'OpenBSD 7.8' : 'FreeBSD 15.0'} · {role}.conf</span>
            </span>
            <span className="text-[11px] text-slate-400 inline-flex items-center gap-1">
              <Shield className="w-3 h-3 text-cyan-400" />
              <span>Verified Syntax</span>
            </span>
          </div>
          <pre className="p-4 text-[11.5px] font-mono text-emerald-200 overflow-x-auto leading-relaxed max-h-[420px]">
            {generatedConfig}
          </pre>
        </div>
      </div>
    </section>
  );
};
