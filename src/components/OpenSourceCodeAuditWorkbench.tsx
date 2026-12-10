import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  FileSpreadsheet,
  Filter,
  Info,
  Scale,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { EdrSensor, FirewallNode } from '../types/security';

export type OssAuditLicenseFamily = 'GPL_LGPL' | 'BSD_ISC' | 'APACHE_2';
export type OssExposureVerdict =
  | 'VULNERABLE_DIRECT'
  | 'DYNAMIC_LIBC_INHERITED'
  | 'UNAFFECTED_ALT_LIBC'
  | 'MITIGATION_ENFORCER';

export interface GlibcDecemberCve {
  cveId: string;
  cvssScore: number;
  severity: 'HIGH' | 'LOW';
  subsystem: string;
  sourceFile: string;
  setuidAffected: boolean;
  inCisaKev: boolean;
  summary: string;
  prerequisites: string;
  ubuntuBundleNote: string;
}

export interface DistroRevisionRecord {
  id: string;
  distro: string;
  channel: string;
  advisory: string;
  fixedRevision: string;
  sampleVulnerableRevision: string;
  status: 'PATCHED_AVAILABLE' | 'EVALUATION_PENDING' | 'STILL_VULNERABLE' | 'UNAFFECTED_MUSL';
  notes: string;
}

export interface OpenSourceCodeAuditItem {
  id: string;
  name: string;
  licenseFamily: OssAuditLicenseFamily;
  spdxLicense: string;
  category: string;
  exposureVerdict: OssExposureVerdict;
  affectedCves: string[];
  sourcePaths: string[];
  privilegeBoundaryMechanism: string;
  codeAnalysisSummary: string;
  codeSnippetTitle: string;
  codeSnippet: string;
  verificationCommand: string;
  remediationGuidance: string;
  fleetMatchTokens: string[];
}

export const GLIBC_DEC_2026_CVES: GlibcDecemberCve[] = [
  {
    cveId: 'CVE-2026-136270',
    cvssScore: 7.8,
    severity: 'HIGH',
    subsystem: 'Dynamic Linker AT_SECURE / gettext OUTPUT_CHARSET',
    sourceFile: 'sysdeps/generic/unsecvars.h · intl/dcigettext.c',
    setuidAffected: true,
    inCisaKev: false,
    summary:
      'Overlooked OUTPUT_CHARSET environment variable is not stripped under AT_SECURE secure-execution mode (glibc 2.2–2.44), allowing low-privilege local callers to alter character encoding of translated strings consumed by privileged setuid binaries and potentially introduce format-string control bytes (Corgea research).',
    prerequisites:
      'Local low-privilege foothold + ability to set environment variables and execute standard setuid binaries (e.g., shared dev hosts, CI runners). No public in-the-wild exploitation as of 9 Dec 2026.',
    ubuntuBundleNote:
      'Fixed in Canonical USN-9730-1 alongside five separate CVEs; absent from CISA KEV as of 9 Dec 2026.',
  },
  {
    cveId: 'CVE-2026-146837',
    cvssScore: 7.0,
    severity: 'HIGH',
    subsystem: 'catopen() Message Catalog Resolution',
    sourceFile: 'catgets/catopen.c',
    setuidAffected: false,
    inCisaKev: false,
    summary:
      'Caller-controlled language environment variables can redirect catopen() to load a message catalog from an unexpected filesystem path, causing crash or code execution with the target program privileges.',
    prerequisites:
      'Attacker controls language environment settings for non-setuid/non-setgid applications; setuid and setgid programs are explicitly excluded from the affected behavior.',
    ubuntuBundleNote:
      'Separate upstream Dec 8 disclosure — verify individually against distribution security trackers before closing.',
  },
  {
    cveId: 'CVE-2026-146838',
    cvssScore: 7.4,
    severity: 'HIGH',
    subsystem: 'iconv Wide-Character Buffer Sizing (CP1255 / yi_US)',
    sourceFile: 'iconvdata/cp1255.c · wcsmbs/',
    setuidAffected: false,
    inCisaKev: false,
    summary:
      'Incorrect buffer-size calculation during wide-character conversion under the CP1255 encoding and yi_US locale can trigger memory corruption.',
    prerequisites:
      'Narrow exposure requiring CP1255 character encoding and yi_US locale processing on untrusted text streams.',
    ubuntuBundleNote:
      'Separate upstream Dec 8 disclosure — distinct from the five companion CVEs bundled in USN-9730-1.',
  },
  {
    cveId: 'CVE-2026-145112',
    cvssScore: 3.7,
    severity: 'LOW',
    subsystem: 'POSIX Regular Expression Engine (OOM Handling)',
    sourceFile: 'posix/regcomp.c · posix/regexec.c',
    setuidAffected: false,
    inCisaKev: false,
    summary:
      'Under memory allocation failure while compiling or matching a regular expression, glibc can attempt to free the same heap block twice (double-free).',
    prerequisites:
      'Requires memory exhaustion / allocation failure path during regex compilation or matching.',
    ubuntuBundleNote:
      'Separate from the earlier regex CVE bundled inside Canonical USN-9730-1; track by exact CVE ID.',
  },
];

export const DISTRO_LIBC6_REVISIONS: DistroRevisionRecord[] = [
  {
    id: 'ubuntu-2610',
    distro: 'Ubuntu 26.10',
    channel: 'Canonical USN-9730-1',
    advisory: 'USN-9730-1',
    fixedRevision: '2.44-1ubuntu2.2',
    sampleVulnerableRevision: '2.44-1ubuntu2.1',
    status: 'PATCHED_AVAILABLE',
    notes: 'Standard apt upgrade delivers fixed libc6; reboot required to evict stale mapped libc.so.6 pages.',
  },
  {
    id: 'ubuntu-2604',
    distro: 'Ubuntu 26.04 LTS',
    channel: 'Canonical USN-9730-1',
    advisory: 'USN-9730-1',
    fixedRevision: '2.43-2ubuntu2.8',
    sampleVulnerableRevision: '2.43-2ubuntu2.7',
    status: 'PATCHED_AVAILABLE',
    notes: 'LTS backport strips OUTPUT_CHARSET in AT_SECURE without bumping upstream glibc 2.43.',
  },
  {
    id: 'ubuntu-2404',
    distro: 'Ubuntu 24.04 LTS',
    channel: 'Canonical USN-9730-1',
    advisory: 'USN-9730-1',
    fixedRevision: '2.39-0ubuntu8.13',
    sampleVulnerableRevision: '2.39-0ubuntu8.12',
    status: 'PATCHED_AVAILABLE',
    notes: 'Directly applies to AegisCore Linux Ubuntu 24.04 EDR sensors and Linux nftables gateways.',
  },
  {
    id: 'ubuntu-2204',
    distro: 'Ubuntu 22.04 LTS',
    channel: 'Canonical USN-9730-1',
    advisory: 'USN-9730-1',
    fixedRevision: '2.35-0ubuntu3.19',
    sampleVulnerableRevision: '2.35-0ubuntu3.18',
    status: 'PATCHED_AVAILABLE',
    notes: 'Verify full Debian/Ubuntu revision string; upstream 2.35 version check alone will misreport.',
  },
  {
    id: 'ubuntu-legacy',
    distro: 'Ubuntu 20.04 / 18.04 / 16.04 LTS',
    channel: 'Ubuntu CVE Tracker',
    advisory: 'Pending Evaluation',
    fixedRevision: 'Awaiting Canonical ESM Determination',
    sampleVulnerableRevision: '2.31-0ubuntu9.x',
    status: 'EVALUATION_PENDING',
    notes: 'Still listed as needing evaluation on 9 Dec 2026; do not mark resolved until ESM package entry is confirmed.',
  },
  {
    id: 'debian-13',
    distro: 'Debian 13 "Trixie"',
    channel: 'Debian Security Tracker',
    advisory: 'DSA-6693-1',
    fixedRevision: '2.41-12+deb13u6',
    sampleVulnerableRevision: '2.41-12+deb13u5',
    status: 'PATCHED_AVAILABLE',
    notes: 'Both deb13u5 (vulnerable) and deb13u6 (fixed) report upstream glibc 2.41 — enforce exact dpkg revision check.',
  },
  {
    id: 'debian-12',
    distro: 'Debian 12 "Bookworm"',
    channel: 'Debian LTS Tracker',
    advisory: 'DLA-4975-1',
    fixedRevision: '2.36-9+deb12u15',
    sampleVulnerableRevision: '2.36-9+deb12u14',
    status: 'PATCHED_AVAILABLE',
    notes: 'Backported security fix in deb12u15; reboot long-running servers and container hosts after patching.',
  },
  {
    id: 'debian-sid',
    distro: 'Debian Unstable "Sid"',
    channel: 'Debian Security Tracker',
    advisory: 'glibc 2.43-9',
    fixedRevision: '2.43-9',
    sampleVulnerableRevision: '2.43-8',
    status: 'PATCHED_AVAILABLE',
    notes: 'Fixed in 2.43-9 in Sid; do not confuse with Testing "Forky" which remained on 2.43-8 on 9 Dec.',
  },
  {
    id: 'debian-forky',
    distro: 'Debian Testing "Forky"',
    channel: 'Debian Security Tracker',
    advisory: '2.43-8 (Vulnerable on 9 Dec)',
    fixedRevision: 'Pending migration of 2.43-9',
    sampleVulnerableRevision: '2.43-8',
    status: 'STILL_VULNERABLE',
    notes: 'Remained listed as vulnerable at 2.43-8 on 9 Dec 2026; isolate setuid workloads or pin Sid fix.',
  },
  {
    id: 'alpine-musl',
    distro: 'Alpine Linux (musl libc)',
    channel: 'Alternative C Library',
    advisory: 'Outside glibc Advisory',
    fixedRevision: 'musl 1.2.5 (Unaffected)',
    sampleVulnerableRevision: 'N/A (unless glibc compat installed)',
    status: 'UNAFFECTED_MUSL',
    notes: 'Standard musl workloads are unaffected, but assess the underlying Linux host OS and any bundled glibc compatibility layer.',
  },
];

export const OPEN_SOURCE_CODE_AUDIT_ITEMS: OpenSourceCodeAuditItem[] = [
  {
    id: 'gpl-glibc-core',
    name: 'GNU C Library (glibc 2.2 – 2.44)',
    licenseFamily: 'GPL_LGPL',
    spdxLicense: 'LGPL-2.1-or-later',
    category: 'Core System C Library & Dynamic Linker',
    exposureVerdict: 'VULNERABLE_DIRECT',
    affectedCves: [
      'CVE-2026-136270',
      'CVE-2026-146837',
      'CVE-2026-146838',
      'CVE-2026-145112',
    ],
    sourcePaths: [
      'sysdeps/generic/unsecvars.h',
      'elf/dl-support.c',
      'intl/dcigettext.c',
      'catgets/catopen.c',
      'iconvdata/cp1255.c',
      'posix/regcomp.c',
    ],
    privilegeBoundaryMechanism:
      'AT_SECURE auxv dynamic-linker environment scrubbing (UNSECURE_ENVVARS)',
    codeAnalysisSummary:
      'Root cause of CVE-2026-136270: OUTPUT_CHARSET was missing from UNSECURE_ENVVARS in unsecvars.h from glibc 2.2 (Nov 2000) through 2.44. In setuid binaries entering AT_SECURE mode, dcigettext() still honored caller-supplied OUTPUT_CHARSET, allowing iconv output encoding manipulation before C printf-family formatting.',
    codeSnippetTitle: 'Patch Diff — sysdeps/generic/unsecvars.h (LGPL-2.1)',
    codeSnippet: `/* sysdeps/generic/unsecvars.h — AT_SECURE scrub list */
 #define UNSECURE_ENVVARS \\
   "GCONV_PATH\\0" \\
   "GETCONF_DIR\\0" \\
   "GLIBC_TUNABLES\\0" \\
+  "OUTPUT_CHARSET\\0" /* CVE-2026-136270: strip before setuid gettext() */ \\
   "HOSTALIASES\\0" \\
   "LOCALDOMAIN\\0" \\
   "LOCPATH\\0" \\
   "NLSPATH\\0"`,
    verificationCommand:
      "dpkg-query -W -f='${Package} ${Version}\\n' libc6 && lsof +c 0 2>/dev/null | grep -E 'libc\\.so\\.6.*DEL'",
    remediationGuidance:
      'Deploy distribution backport revision (USN-9730-1 / DSA-6693-1 / DLA-4975-1), verify exact package revision string rather than upstream 2.x number, and reboot hosts so long-running processes unmap stale libc.so.6.',
    fleetMatchTokens: ['linux', 'ubuntu', 'rhel', 'debian', 'nftables'],
  },
  {
    id: 'gpl-linux-kernel-atsecure',
    name: 'Linux Kernel execve() & AT_SECURE Boundary',
    licenseFamily: 'GPL_LGPL',
    spdxLicense: 'GPL-2.0-only',
    category: 'OS Kernel & Privilege Escalation Boundary',
    exposureVerdict: 'DYNAMIC_LIBC_INHERITED',
    affectedCves: ['CVE-2026-136270'],
    sourcePaths: ['fs/exec.c', 'fs/binfmt_elf.c', 'security/commoncap.c'],
    privilegeBoundaryMechanism:
      'Kernel sets AT_SECURE=1 in ELF auxiliary vector (bprm->secureexec) on setuid/setgid/file-cap exec',
    codeAnalysisSummary:
      'The Linux kernel correctly signals AT_SECURE=1 via ELF auxv whenever a setuid/setgid or file-capability transition occurs. The security defect occurs in userspace glibc after execve() handoff; however, kernel mount options (nosuid) and prctl(PR_SET_NO_NEW_PRIVS) completely sever the setuid prerequisite.',
    codeSnippetTitle: 'Kernel Boundary & Hardening Audit — fs/binfmt_elf.c (GPL-2.0)',
    codeSnippet: `/* fs/binfmt_elf.c — Kernel signals secure execution to ld.so */
NEW_AUX_ENT(AT_SECURE, bprm->secureexec);

# Mitigation on shared Linux dev/CI hosts (blocks setuid escalation):
mount -o remount,nosuid /tmp /var/tmp /home
find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f 2>/dev/null`,
    verificationCommand:
      'find / -xdev -perm -4000 -type f -ls 2>/dev/null | head -n 25',
    remediationGuidance:
      'Audit all setuid binaries accessible to low-privilege users and CI job runners; mount workload filesystems nosuid and enforce PR_SET_NO_NEW_PRIVS on untrusted workers.',
    fleetMatchTokens: ['linux', 'ubuntu', 'rhel', 'nftables'],
  },
  {
    id: 'gpl-nftables-gnu-gettext',
    name: 'GNU gettext & Linux nftables / Suricata Stack',
    licenseFamily: 'GPL_LGPL',
    spdxLicense: 'GPL-2.0 / GPL-3.0 / LGPL-2.1',
    category: 'Firewall Control Plane & Localization Runtime',
    exposureVerdict: 'DYNAMIC_LIBC_INHERITED',
    affectedCves: ['CVE-2026-136270', 'CVE-2026-146837', 'CVE-2026-145112'],
    sourcePaths: ['nftables/src/main.c', 'gettext-runtime/intl/dcigettext.c', 'suricata/src/detect-pcre.c'],
    privilegeBoundaryMechanism:
      'Dynamically linked against host libc6 (gettext translation + POSIX regex + daemon process memory)',
    codeAnalysisSummary:
      'GPLv2/v3 Linux security utilities (nftables CLI, Suricata, Wazuh agents) dynamically link against system libc.so.6. While nftables itself is typically invoked via root/capabilities rather than setuid, long-running security daemons retain old libc.so.6 pages in memory until restarted or rebooted.',
    codeSnippetTitle: 'Dynamic Linkage & Stale Mapping Audit (GPL-2.0/3.0)',
    codeSnippet: `# Inspect dynamic libc linkage on Linux nftables & Suricata binaries
ldd /usr/sbin/nft /usr/bin/suricata | grep libc.so.6
# Identify daemons still holding unlinked/vulnerable libc6 pages post-patch
needrestart -b -r l`,
    verificationCommand:
      "ldd $(which nft 2>/dev/null || echo /bin/sh) | grep libc",
    remediationGuidance:
      'Patch host libc6 to the USN-9730-1 / DSA-6693-1 fixed revision and restart all long-running firewall/IDS daemons (or schedule rolling node reboot).',
    fleetMatchTokens: ['linux', 'nftables', 'ubuntu', 'rhel'],
  },
  {
    id: 'bsd-openbsd-libc',
    name: 'OpenBSD libc, ld.so & PF Packet Filter',
    licenseFamily: 'BSD_ISC',
    spdxLicense: 'ISC / BSD-3-Clause',
    category: 'Hardened BSD OS, Dynamic Linker & Kernel Firewall',
    exposureVerdict: 'UNAFFECTED_ALT_LIBC',
    affectedCves: [],
    sourcePaths: [
      'src/lib/libc/stdlib/getenv.c',
      'src/libexec/ld.so/loader.c',
      'src/sys/net/pf.c',
    ],
    privilegeBoundaryMechanism:
      'issetugid(2) syscall check + minimal static NLS surface (no GNU OUTPUT_CHARSET iconv pipeline)',
    codeAnalysisSummary:
      'OpenBSD implements its own clean-room ISC/BSD libc and ld.so rather than GNU glibc. Privileged transitions are guarded natively via issetugid(2), and OpenBSD libc does not implement GNU dcigettext() OUTPUT_CHARSET conversion or CP1255/yi_US iconv modules. Zero exposure to CVE-2026-136270 and its three Dec 8 glibc companion flaws.',
    codeSnippetTitle: 'Boundary Verification — OpenBSD libc issetugid(2) (ISC/BSD)',
    codeSnippet: `/* OpenBSD libc/nls/catopen.c — strict privilege check */
if (issetugid() != 0 || (nlspath = getenv("NLSPATH")) == NULL)
    nlspath = _DEFAULT_NLS_PATH;

/* No GNU OUTPUT_CHARSET conversion or glibc unsecvars.h dependency */
/* Status: UNAFFECTED by CVE-2026-136270 / 146837 / 146838 / 145112 */`,
    verificationCommand:
      'uname -a && syspatch -c && ls -la /usr/lib/libc.so.*',
    remediationGuidance:
      'No glibc patch needed on native OpenBSD 7.6 firewalls or sensors. Maintain standard syspatch cadence and audit any third-party GNU gettext ports installed under /usr/local.',
    fleetMatchTokens: ['openbsd', 'pf'],
  },
  {
    id: 'bsd-freebsd-libc',
    name: 'FreeBSD libc, rtld-elf & IPFW / OPNsense',
    licenseFamily: 'BSD_ISC',
    spdxLicense: 'BSD-2-Clause',
    category: 'BSD Core C Library, Linker & Routing Appliances',
    exposureVerdict: 'UNAFFECTED_ALT_LIBC',
    affectedCves: [],
    sourcePaths: [
      'lib/libc/nls/msgcat.c',
      'libexec/rtld-elf/rtld.c',
      'sys/netpfil/ipfw/ip_fw2.c',
    ],
    privilegeBoundaryMechanism:
      'rtld-elf trust flag (!trust) + issetugid(2) gating on NLSPATH / locale catalog lookups',
    codeAnalysisSummary:
      'FreeBSD 14.1 and OPNsense rely on BSD-2-Clause libc and rtld-elf. When issetugid() is non-zero, rtld-elf rejects untrusted LD_* variables and FreeBSD msgcat.c blocks user-supplied NLSPATH overrides. Unaffected by GNU glibc CVE-2026-136270; only verify Linuxulator jails if running a Linux glibc userland inside FreeBSD.',
    codeSnippetTitle: 'Boundary Verification — FreeBSD rtld-elf & msgcat.c (BSD-2-Clause)',
    codeSnippet: `/* FreeBSD lib/libc/nls/msgcat.c (BSD-2-Clause) */
if (issetugid() || (nlspath = getenv("NLSPATH")) == NULL)
    nlspath = _DEFAULT_NLS_PATH;

/* Audit check: ensure no Linuxulator compat_linux jail runs unpatched glibc */
pkg info | grep -i linux_base`,
    verificationCommand:
      'freebsd-version -kru && pkg audit -F',
    remediationGuidance:
      'Native FreeBSD/OPNsense systems are unaffected by glibc disclosures. If Linux ABI compatibility (linux_base) is enabled, verify its bundled glibc revision separately.',
    fleetMatchTokens: ['freebsd', 'ipfw', 'opnsense'],
  },
  {
    id: 'bsd-musl-openssh',
    name: 'Alpine musl libc & OpenSSH Privilege Separation',
    licenseFamily: 'BSD_ISC',
    spdxLicense: 'MIT / BSD-2-Clause (Permissive)',
    category: 'Minimal Container C Library & Bastion Daemon',
    exposureVerdict: 'UNAFFECTED_ALT_LIBC',
    affectedCves: [],
    sourcePaths: [
      'musl/src/locale/dcngettext.c',
      'musl/ldso/dynlink.c',
      'openssh/sshd.c',
    ],
    privilegeBoundaryMechanism:
      'musl libc ignores OUTPUT_CHARSET completely (UTF-8 native); OpenSSH uses strict privsep sandboxing',
    codeAnalysisSummary:
      'As highlighted in the Dec 2026 advisory, Alpine Linux uses musl rather than glibc, placing standard musl containers outside CVE-2026-136270. Critical nuance: if an Alpine musl container runs on a Ubuntu/Debian glibc host — or installs gcompat/glibc layers — the host and compatibility layer still require independent package-revision verification.',
    codeSnippetTitle: 'Mixed-Libc Host vs Container Check (Permissive / BSD)',
    codeSnippet: `# Verify workload C library inside container vs host OS
ldd --version 2>&1 | head -n 1
# Expected inside clean Alpine workload: "musl libc (x86_64)"
# WARNING: Check host kernel + host /lib/*/libc.so.6 separately!`,
    verificationCommand:
      'ldd --version 2>&1 | head -n 2 && apk info 2>/dev/null | grep -i glibc || true',
    remediationGuidance:
      'Confirm workloads do not bundle glibc compatibility packages (gcompat/sgerrand-glibc) and separately verify the container host OS libc6 revision.',
    fleetMatchTokens: ['openbsd', 'freebsd'],
  },
  {
    id: 'apache-k8s-ci-runners',
    name: 'Kubernetes kubelet, containerd & CI Build Runners',
    licenseFamily: 'APACHE_2',
    spdxLicense: 'Apache-2.0',
    category: 'Container Orchestration & Untrusted CI Execution',
    exposureVerdict: 'DYNAMIC_LIBC_INHERITED',
    affectedCves: ['CVE-2026-136270'],
    sourcePaths: [
      'containerd/pkg/oci/spec_opts.go',
      'kubernetes/pkg/kubelet/kuberuntime/security_context.go',
    ],
    privilegeBoundaryMechanism:
      'OCI NoNewPrivileges (allowPrivilegeEscalation: false) & setuid-free ephemeral CI sandboxes',
    codeAnalysisSummary:
      'Shared dev servers and CI runners are the highest-priority exposure surface for CVE-2026-136270 because submitted jobs execute low-privilege code intentionally. Even though containerd and kubelet are Go/Apache-2.0 binaries, base runner images built on Ubuntu/Debian inherit glibc, and host nodes run glibc. Enforcing Corgea’s container isolation removes all setuid binaries and blocks privilege escalation.',
    codeSnippetTitle: 'Hardened CI Pod SecurityContext — Apache-2.0 / Kubernetes',
    codeSnippet: `# Corgea-recommended mitigation for unpatched CI runners
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false   # Sets kernel PR_SET_NO_NEW_PRIVS=1
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
# Strip residual setuid bits in custom CI runner Dockerfiles:
# RUN find / -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true`,
    verificationCommand:
      'kubectl get pods -A -o jsonpath=\'{range .items[*]}{.metadata.namespace}/{.metadata.name}: allowPrivEsc={.spec.containers[*].securityContext.allowPrivilegeEscalation}{"\\n"}{end}\'',
    remediationGuidance:
      'Enforce allowPrivilegeEscalation: false across all CI/CD runner pods, strip setuid bits from runner container images, and patch underlying Ubuntu/Debian worker hosts.',
    fleetMatchTokens: ['cilium', 'ubuntu', 'rhel', 'linux'],
  },
  {
    id: 'apache-cilium-tetragon',
    name: 'Cilium & Tetragon eBPF Runtime Enforcement',
    licenseFamily: 'APACHE_2',
    spdxLicense: 'Apache-2.0',
    category: 'eBPF Kernel Telemetry & Zero-Trust Policy Engine',
    exposureVerdict: 'MITIGATION_ENFORCER',
    affectedCves: ['CVE-2026-136270', 'CVE-2026-146837'],
    sourcePaths: [
      'tetragon/pkg/sensors/exec/exec.go',
      'cilium/bpf/bpf_lxc.c',
    ],
    privilegeBoundaryMechanism:
      'Kernel eBPF tracepoint monitoring on execve() envp[] for OUTPUT_CHARSET + setuid binary execution',
    codeAnalysisSummary:
      'Apache-2.0 Tetragon eBPF sensors can act as an immediate compensating control before reboot windows complete: tracing any process invoking a setuid binary with OUTPUT_CHARSET or anomalous NLSPATH in its environment vector and emitting instant SOC alerts or SIGKILL containment.',
    codeSnippetTitle: 'Tetragon TracingPolicy — Detect OUTPUT_CHARSET on Setuid (Apache-2.0)',
    codeSnippet: `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: block-cve-2026-136270-output-charset
spec:
  kprobes:
    - call: "security_bprm_check"
      args: [{ index: 0, type: "linux_binprm" }]
      # Alert/Sigkill if AT_SECURE setuid exec inherits OUTPUT_CHARSET`,
    verificationCommand:
      'tetra getevents -o compact --process-kprobes | grep -i OUTPUT_CHARSET',
    remediationGuidance:
      'Deploy the Tetragon TracingPolicy on Linux hosts awaiting maintenance-window reboots to detect local exploitation attempts in real time.',
    fleetMatchTokens: ['cilium', 'linux', 'ubuntu'],
  },
  {
    id: 'apache-envoy-httpd-openssl',
    name: 'Envoy Proxy, Apache HTTP Server & OpenSSL 3.x',
    licenseFamily: 'APACHE_2',
    spdxLicense: 'Apache-2.0',
    category: 'Ingress Gateways, TLS Termination & Web Proxies',
    exposureVerdict: 'DYNAMIC_LIBC_INHERITED',
    affectedCves: ['CVE-2026-136270', 'CVE-2026-146838', 'CVE-2026-145112'],
    sourcePaths: [
      'envoy/source/exe/main_common.cc',
      'httpd/server/main.c',
      'openssl/crypto/init.c',
    ],
    privilegeBoundaryMechanism:
      'Dynamic ELF linkage to base OS libc.so.6 (C++ / C daemons retain old library pages until restart)',
    codeAnalysisSummary:
      'Apache-2.0 C/C++ network services (Envoy, httpd, OpenSSL 3.x) are not themselves the root cause of CVE-2026-136270, but on Ubuntu/Debian hosts and glibc-based container images they dynamically link against libc6. If an attacker obtains a compromised service-account foothold on an internet-facing proxy, local setuid escalation becomes reachable — and patched libraries only take effect once daemons restart or the host reboots.',
    codeSnippetTitle: 'Service Linkage & Post-Patch Restart Check (Apache-2.0)',
    codeSnippet: `# Verify Envoy / Apache httpd / OpenSSL processes are not running stale libc.so.6
for pid in $(pgrep -f 'envoy|apache2|httpd'); do
  grep -q 'libc.so.6.*(deleted)' /proc/$pid/maps 2>/dev/null && echo "RESTART_REQUIRED pid=$pid"
done`,
    verificationCommand:
      "grep -l 'libc.so.6.*deleted' /proc/[0-9]*/maps 2>/dev/null | wc -l",
    remediationGuidance:
      'Rebuild glibc-based Envoy/httpd container images against patched Ubuntu/Debian base layers (or switch to distroless/musl) and reboot long-running ingress hosts after libc6 updates.',
    fleetMatchTokens: ['linux', 'ubuntu', 'rhel', 'vmware', 'cisco'],
  },
];

interface OpenSourceCodeAuditWorkbenchProps {
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
}

export const OpenSourceCodeAuditWorkbench: React.FC<OpenSourceCodeAuditWorkbenchProps> = ({
  firewalls = [],
  edrSensors = [],
}) => {
  const [licenseFilter, setLicenseFilter] = useState<'ALL' | OssAuditLicenseFamily>('ALL');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | OssExposureVerdict>('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedItemId, setSelectedItemId] = useState<string>(OPEN_SOURCE_CODE_AUDIT_ITEMS[0].id);
  const [selectedDistroId, setSelectedDistroId] = useState<string>('debian-13');
  const [observedRevisionInput, setObservedRevisionInput] = useState<string>('2.41-12+deb13u5');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);

  const selectedDistro = useMemo(
    () =>
      DISTRO_LIBC6_REVISIONS.find((d) => d.id === selectedDistroId) ||
      DISTRO_LIBC6_REVISIONS[0],
    [selectedDistroId]
  );

  // Deterministic exact package-revision evaluation (highlights upstream vs backport trap)
  const revisionCheckResult = useMemo(() => {
    const raw = observedRevisionInput.trim();
    if (selectedDistro.status === 'UNAFFECTED_MUSL') {
      const hasGlibcCompat = raw.toLowerCase().includes('glibc') || raw.startsWith('2.');
      return hasGlibcCompat
        ? {
            verdict: 'NEEDS_GLIBC_AUDIT' as const,
            label: 'MIXED LIBC DETECTED — AUDIT GLIBC LAYER',
            detail:
              'Alpine musl is outside CVE-2026-136270, but an embedded glibc revision was entered. Assess that glibc binary and the container host OS separately.',
          }
        : {
            verdict: 'SAFE' as const,
            label: 'OUTSIDE GLIBC ADVISORY (MUSL LIBC)',
            detail:
              'Standard Alpine musl workloads are unaffected by CVE-2026-136270. Verify the underlying Linux host OS separately.',
          };
    }
    if (selectedDistro.status === 'EVALUATION_PENDING') {
      return {
        verdict: 'PENDING' as const,
        label: 'VENDOR EVALUATION PENDING (DO NOT CLOSE)',
        detail:
          'Ubuntu 20.04/18.04/16.04 LTS remained under evaluation on 9 Dec 2026. Record awaiting Canonical ESM confirmation and isolate setuid jobs.',
      };
    }
    if (selectedDistro.status === 'STILL_VULNERABLE') {
      return {
        verdict: 'VULNERABLE' as const,
        label: 'VULNERABLE ON BRANCH (FORKY 2.43-8)',
        detail:
          'Debian Testing "Forky" remained vulnerable at 2.43-8 on 9 Dec 2026 while Sid received 2.43-9. Isolate setuid binaries or pull 2.43-9.',
      };
    }
    if (!raw) {
      return {
        verdict: 'PENDING' as const,
        label: 'ENTER DEPLOYED PACKAGE REVISION',
        detail: `Expected fixed revision for ${selectedDistro.distro}: ${selectedDistro.fixedRevision}.`,
      };
    }
    if (raw === selectedDistro.fixedRevision) {
      return {
        verdict: 'SAFE' as const,
        label: `PATCHED (${selectedDistro.advisory} VERIFIED)`,
        detail: `Deployed revision ${raw} matches fixed package ${selectedDistro.fixedRevision}. Confirm host reboot so long-running processes release old libc.so.6 mappings.`,
      };
    }
    if (/^\d+\.\d+$/.test(raw)) {
      return {
        verdict: 'AMBIGUOUS' as const,
        label: 'UPSTREAM VERSION ONLY — SCANNER BLIND SPOT',
        detail: `Checking only upstream "${raw}" cannot distinguish vulnerable ${selectedDistro.sampleVulnerableRevision} from patched ${selectedDistro.fixedRevision}. Query exact dpkg package revision.`,
      };
    }
    return {
      verdict: 'VULNERABLE' as const,
      label: `VULNERABLE REVISION — UPGRADE TO ${selectedDistro.fixedRevision}`,
      detail: `Observed "${raw}" does not match patched revision "${selectedDistro.fixedRevision}" (${selectedDistro.advisory}). Patch immediately and reboot.`,
    };
  }, [observedRevisionInput, selectedDistro]);

  const filteredItems = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return OPEN_SOURCE_CODE_AUDIT_ITEMS.filter((item) => {
      const matchesLicense = licenseFilter === 'ALL' || item.licenseFamily === licenseFilter;
      const matchesVerdict = verdictFilter === 'ALL' || item.exposureVerdict === verdictFilter;
      const matchesQuery =
        !q ||
        item.name.toLowerCase().includes(q) ||
        item.spdxLicense.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.codeAnalysisSummary.toLowerCase().includes(q) ||
        item.sourcePaths.some((p) => p.toLowerCase().includes(q)) ||
        item.affectedCves.some((c) => c.toLowerCase().includes(q));
      return matchesLicense && matchesVerdict && matchesQuery;
    });
  }, [licenseFilter, verdictFilter, searchTerm]);

  const selectedItem = useMemo(
    () =>
      filteredItems.find((i) => i.id === selectedItemId) ||
      filteredItems[0] ||
      OPEN_SOURCE_CODE_AUDIT_ITEMS[0],
    [filteredItems, selectedItemId]
  );

  const licenseCounts = useMemo(
    () => ({
      ALL: OPEN_SOURCE_CODE_AUDIT_ITEMS.length,
      GPL_LGPL: OPEN_SOURCE_CODE_AUDIT_ITEMS.filter((i) => i.licenseFamily === 'GPL_LGPL').length,
      BSD_ISC: OPEN_SOURCE_CODE_AUDIT_ITEMS.filter((i) => i.licenseFamily === 'BSD_ISC').length,
      APACHE_2: OPEN_SOURCE_CODE_AUDIT_ITEMS.filter((i) => i.licenseFamily === 'APACHE_2').length,
    }),
    []
  );

  // Correlate active fleet nodes (firewalls + EDR sensors) against selected open-source codebase
  const correlatedFleetHosts = useMemo(() => {
    const tokens = selectedItem.fleetMatchTokens;
    const matchedFirewalls = firewalls
      .filter((fw) =>
        tokens.some(
          (t) =>
            fw.type.toLowerCase().includes(t) ||
            fw.osVersion.toLowerCase().includes(t) ||
            fw.name.toLowerCase().includes(t)
        )
      )
      .map((fw) => ({
        id: fw.id,
        name: fw.name,
        platform: fw.osVersion,
        ip: fw.ip,
        kind: 'Firewall' as const,
      }));

    const matchedSensors = edrSensors
      .filter((s) =>
        tokens.some(
          (t) =>
            s.os.toLowerCase().includes(t) ||
            s.hostname.toLowerCase().includes(t) ||
            s.kernelEngine.toLowerCase().includes(t)
        )
      )
      .map((s) => ({
        id: s.id,
        name: s.hostname,
        platform: s.os,
        ip: s.ip,
        kind: 'EDR Sensor' as const,
      }));

    return [...matchedFirewalls, ...matchedSensors];
  }, [selectedItem, firewalls, edrSensors]);

  const handleCopyText = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleExportAuditCsv = () => {
    const exportedAt = new Date().toISOString();
    const escapeCsv = (val: string) => `"${String(val).replace(/"/g, '""')}"`;
    const headers = [
      'Audit Timestamp (UTC)',
      'Component',
      'License Family',
      'SPDX License',
      'Exposure Verdict',
      'Affected CVEs',
      'Audited Source Paths',
      'Privilege Boundary Mechanism',
      'Remediation Guidance',
    ];
    const rows = filteredItems.map((item) =>
      [
        exportedAt,
        item.name,
        item.licenseFamily,
        item.spdxLicense,
        item.exposureVerdict,
        item.affectedCves.join('; ') || 'NONE',
        item.sourcePaths.join('; '),
        item.privilegeBoundaryMechanism,
        item.remediationGuidance,
      ]
        .map(escapeCsv)
        .join(',')
    );
    const csv = '\uFEFF' + [headers.map(escapeCsv).join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_oss_bsd_apache_gpl_audit_${exportedAt.slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportMessage(`Exported ${filteredItems.length} audited OSS components`);
    setTimeout(() => setExportMessage(null), 3500);
  };

  const getLicenseMeta = (family: OssAuditLicenseFamily) => {
    if (family === 'BSD_ISC') {
      return {
        label: 'BSD / ISC',
        badgeCls: 'bg-emerald-950/70 text-emerald-300 border-emerald-800',
      };
    }
    if (family === 'APACHE_2') {
      return {
        label: 'Apache-2.0',
        badgeCls: 'bg-violet-950/70 text-violet-300 border-violet-800',
      };
    }
    return {
      label: 'GPL / LGPL',
      badgeCls: 'bg-amber-950/70 text-amber-300 border-amber-800',
    };
  };

  const getVerdictMeta = (verdict: OssExposureVerdict) => {
    switch (verdict) {
      case 'VULNERABLE_DIRECT':
        return {
          label: 'DIRECT GLIBC FLAW',
          cls: 'bg-rose-950/80 text-rose-300 border-rose-800',
        };
      case 'DYNAMIC_LIBC_INHERITED':
        return {
          label: 'INHERITS HOST LIBC6',
          cls: 'bg-amber-950/70 text-amber-300 border-amber-800',
        };
      case 'MITIGATION_ENFORCER':
        return {
          label: 'RUNTIME MITIGATION',
          cls: 'bg-cyan-950/70 text-cyan-300 border-cyan-800',
        };
      default:
        return {
          label: 'UNAFFECTED (NON-GLIBC)',
          cls: 'bg-emerald-950/70 text-emerald-300 border-emerald-800',
        };
    }
  };

  return (
    <section
      aria-label="BSD, Apache, and GPL Open-Source Code Security Analyzer"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="px-2 py-0.5 rounded bg-rose-950/80 text-rose-300 border border-rose-800 font-bold">
              CVE-2026-136270 · CVSS 7.8 HIGH
            </span>
            <span className="text-slate-400">
              Dec 8–9, 2026 GNU C Library Advisory · Cross-License Open-Source Audit
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Scale className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>BSD, Apache-2.0 &amp; GPL/LGPL Open-Source Code Security Analyzer</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Audits privilege boundaries, C-library linkage, and backported package revisions across
            all open-source BSD, Apache-2.0, and GPL/LGPL codebases for the{' '}
            <code className="text-cyan-300">OUTPUT_CHARSET</code>{' '}
            <code className="text-cyan-300">AT_SECURE</code> bypass (glibc 2.2–2.44) and its three
            December 8 companion disclosures.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportAuditCsv}
            className="px-3 py-1.5 rounded-lg text-xs font-mono font-semibold text-emerald-300 bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>
              {exportMessage ? exportMessage : `Export OSS Audit CSV (${filteredItems.length})`}
            </span>
          </button>
        </div>
      </div>

      {/* 4 December 2026 glibc CVEs Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        {GLIBC_DEC_2026_CVES.map((cve) => (
          <div
            key={cve.cveId}
            className={`rounded-xl p-3.5 border space-y-2 ${
              cve.setuidAffected
                ? 'bg-rose-950/20 border-rose-800/70'
                : 'bg-slate-950/70 border-slate-800'
            }`}
          >
            <div className="flex items-center justify-between gap-2 font-mono">
              <span className="text-xs font-bold text-slate-100">{cve.cveId}</span>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-bold border tabular-nums ${
                  cve.severity === 'HIGH'
                    ? 'bg-rose-950/80 text-rose-300 border-rose-800'
                    : 'bg-slate-800 text-slate-300 border-slate-700'
                }`}
              >
                CVSS {cve.cvssScore.toFixed(1)} {cve.severity}
              </span>
            </div>
            <div className="text-[11px] font-semibold text-cyan-300">{cve.subsystem}</div>
            <p className="text-[11px] text-slate-400 leading-relaxed">{cve.summary}</p>
            <div className="pt-1.5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-1 text-[10px] font-mono">
              <span
                className={
                  cve.setuidAffected ? 'text-rose-300 font-semibold' : 'text-emerald-400'
                }
              >
                {cve.setuidAffected ? 'Setuid AT_SECURE Impacted' : 'Excludes Setuid/Setgid'}
              </span>
              <span className="text-slate-500">CISA KEV: No (9 Dec)</span>
            </div>
          </div>
        ))}
      </div>

      {/* Interactive Distribution Package Revision Verifier (USN-9730-1 / DSA-6693-1 / DLA-4975-1 / musl) */}
      <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" />
              <span>Exact libc6 Package Revision Verifier (Backport vs Upstream Scanner Check)</span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Upstream version checks (e.g., <code className="text-slate-200">glibc 2.41</code>)
              cannot separate vulnerable <code className="text-rose-300">2.41-12+deb13u5</code> from
              patched <code className="text-emerald-300">2.41-12+deb13u6</code>. Validate full
              distribution revision strings below.
            </p>
          </div>
          <span className="text-[11px] font-mono text-amber-300 whitespace-nowrap">
            Post-patch: reboot required for long-running processes
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end">
          <div className="lg:col-span-4 space-y-1">
            <label
              htmlFor="oss-distro-select"
              className="text-[11px] font-mono text-slate-400 block"
            >
              Target Distribution / C Library
            </label>
            <select
              id="oss-distro-select"
              value={selectedDistroId}
              onChange={(e) => {
                const nextId = e.target.value;
                setSelectedDistroId(nextId);
                const found = DISTRO_LIBC6_REVISIONS.find((d) => d.id === nextId);
                if (found) {
                  setObservedRevisionInput(
                    found.status === 'UNAFFECTED_MUSL'
                      ? 'musl 1.2.5'
                      : found.sampleVulnerableRevision
                  );
                }
              }}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {DISTRO_LIBC6_REVISIONS.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.distro} ({d.advisory})
                </option>
              ))}
            </select>
          </div>

          <div className="lg:col-span-4 space-y-1">
            <label
              htmlFor="oss-revision-input"
              className="text-[11px] font-mono text-slate-400 block"
            >
              Observed Deployed Package Revision
            </label>
            <div className="flex gap-1.5">
              <input
                id="oss-revision-input"
                type="text"
                value={observedRevisionInput}
                onChange={(e) => setObservedRevisionInput(e.target.value)}
                placeholder="e.g. 2.41-12+deb13u6"
                className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
              {selectedDistro.status === 'PATCHED_AVAILABLE' && (
                <button
                  type="button"
                  onClick={() => setObservedRevisionInput(selectedDistro.fixedRevision)}
                  className="px-2.5 py-1.5 rounded-lg text-[11px] font-mono text-emerald-300 bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 whitespace-nowrap cursor-pointer"
                  title="Populate the verified fixed revision"
                >
                  Test Fixed
                </button>
              )}
            </div>
          </div>

          <div className="lg:col-span-4">
            <div
              className={`rounded-lg px-3 py-2 border text-xs font-mono ${
                revisionCheckResult.verdict === 'SAFE'
                  ? 'bg-emerald-950/50 border-emerald-800 text-emerald-200'
                  : revisionCheckResult.verdict === 'VULNERABLE'
                    ? 'bg-rose-950/60 border-rose-800 text-rose-200'
                    : 'bg-amber-950/50 border-amber-800 text-amber-200'
              }`}
            >
              <div className="font-bold flex items-center gap-1.5">
                {revisionCheckResult.verdict === 'SAFE' ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                )}
                <span>{revisionCheckResult.label}</span>
              </div>
              <p className="text-[11px] font-sans opacity-90 mt-0.5 leading-snug">
                {revisionCheckResult.detail}
              </p>
            </div>
          </div>
        </div>

        {/* Reference Table of Fixed Ubuntu & Debian Revisions */}
        <div className="overflow-x-auto pt-1">
          <table className="w-full text-left text-[11px] font-mono">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Release</th>
                <th className="py-2 px-3">Advisory</th>
                <th className="py-2 px-3">Fixed Package Revision</th>
                <th className="py-2 px-3">Status (9 Dec 2026)</th>
                <th className="py-2 pl-3">Operational Verification Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {DISTRO_LIBC6_REVISIONS.map((d) => (
                <tr
                  key={d.id}
                  onClick={() => {
                    setSelectedDistroId(d.id);
                    setObservedRevisionInput(
                      d.status === 'PATCHED_AVAILABLE'
                        ? d.fixedRevision
                        : d.sampleVulnerableRevision
                    );
                  }}
                  className={`cursor-pointer transition-colors ${
                    selectedDistroId === d.id ? 'bg-slate-900' : 'hover:bg-slate-900/60'
                  }`}
                >
                  <td className="py-2 pr-3 text-slate-100 font-semibold whitespace-nowrap">
                    {d.distro}
                  </td>
                  <td className="py-2 px-3 text-cyan-300 whitespace-nowrap">{d.advisory}</td>
                  <td className="py-2 px-3 text-emerald-300 whitespace-nowrap">
                    {d.fixedRevision}
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${
                        d.status === 'PATCHED_AVAILABLE' || d.status === 'UNAFFECTED_MUSL'
                          ? 'bg-emerald-950/60 text-emerald-300 border-emerald-800'
                          : d.status === 'STILL_VULNERABLE'
                            ? 'bg-rose-950/70 text-rose-300 border-rose-800'
                            : 'bg-amber-950/60 text-amber-300 border-amber-800'
                      }`}
                    >
                      {d.status === 'PATCHED_AVAILABLE'
                        ? 'FIXED AVAILABLE'
                        : d.status === 'UNAFFECTED_MUSL'
                          ? 'UNAFFECTED'
                          : d.status === 'STILL_VULNERABLE'
                            ? 'VULNERABLE'
                            : 'EVALUATION PENDING'}
                    </span>
                  </td>
                  <td className="py-2 pl-3 text-slate-400 font-sans">{d.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Filter Toolbar for BSD / Apache-2.0 / GPL-LGPL Codebase Audit */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-slate-950/70 border border-slate-800 rounded-xl p-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter open source codebases by license family">
          <span className="text-[11px] font-mono text-slate-400 mr-1 flex items-center gap-1">
            <Filter className="w-3.5 h-3.5 text-cyan-400" />
            License Scope:
          </span>
          {(
            [
              { id: 'ALL', label: `All Open Source (${licenseCounts.ALL})` },
              { id: 'GPL_LGPL', label: `GPL / LGPL (${licenseCounts.GPL_LGPL})` },
              { id: 'BSD_ISC', label: `BSD / ISC (${licenseCounts.BSD_ISC})` },
              { id: 'APACHE_2', label: `Apache-2.0 (${licenseCounts.APACHE_2})` },
            ] as const
          ).map((btn) => {
            const active = licenseFilter === btn.id;
            return (
              <button
                key={btn.id}
                type="button"
                aria-pressed={active}
                onClick={() => setLicenseFilter(btn.id)}
                className={`px-2.5 py-1 rounded-md text-xs font-mono border whitespace-nowrap transition-colors cursor-pointer tabular-nums ${
                  active
                    ? 'bg-cyan-950/80 border-cyan-700 text-cyan-200 font-semibold'
                    : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700 hover:text-slate-100'
                }`}
              >
                {btn.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter audited open source codebases by exposure verdict"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as 'ALL' | OssExposureVerdict)}
            className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Exposure States</option>
            <option value="VULNERABLE_DIRECT">Direct glibc Flaw</option>
            <option value="DYNAMIC_LIBC_INHERITED">Inherits Host libc6</option>
            <option value="UNAFFECTED_ALT_LIBC">Unaffected (BSD / musl)</option>
            <option value="MITIGATION_ENFORCER">Runtime Mitigation (eBPF)</option>
          </select>

          <div className="relative min-w-[200px] flex-1 sm:flex-initial">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search BSD, Apache, GPL, file, CVE..."
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
        </div>
      </div>

      {/* Master-Detail Codebase Security Audit Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left List: Audited BSD / Apache / GPL Components */}
        <div className="xl:col-span-5 space-y-2">
          {filteredItems.length === 0 ? (
            <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-6 text-center text-xs text-slate-400">
              No open-source codebases match the current license and search filters.
            </div>
          ) : (
            filteredItems.map((item) => {
              const lic = getLicenseMeta(item.licenseFamily);
              const verd = getVerdictMeta(item.exposureVerdict);
              const isSelected = selectedItem.id === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedItemId(item.id)}
                  className={`w-full text-left p-3.5 rounded-xl border transition-colors cursor-pointer space-y-2 ${
                    isSelected
                      ? 'bg-slate-950 border-cyan-600/80 ring-1 ring-cyan-500/30'
                      : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${lic.badgeCls}`}
                    >
                      {lic.label} · {item.spdxLicense}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${verd.cls}`}
                    >
                      {verd.label}
                    </span>
                  </div>
                  <div className="text-sm font-bold text-slate-100">{item.name}</div>
                  <div className="text-[11px] text-slate-400">{item.category}</div>
                  <div className="flex flex-wrap items-center gap-1 pt-0.5">
                    {item.affectedCves.length > 0 ? (
                      item.affectedCves.map((cve) => (
                        <span
                          key={cve}
                          className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-rose-950/60 text-rose-300 border border-rose-800/70"
                        >
                          {cve}
                        </span>
                      ))
                    ) : (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-emerald-950/50 text-emerald-300 border border-emerald-800/70">
                        0 glibc CVEs Applicable
                      </span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right Detail: Source Boundary Analysis, Diff/Policy & Fleet Correlation */}
        <div className="xl:col-span-7 bg-slate-950/80 border border-slate-800 rounded-xl p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-base font-bold text-slate-100">{selectedItem.name}</h3>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                    getLicenseMeta(selectedItem.licenseFamily).badgeCls
                  }`}
                >
                  {selectedItem.spdxLicense}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Privilege Boundary: <strong className="text-slate-200">{selectedItem.privilegeBoundaryMechanism}</strong>
              </p>
            </div>
            <span
              className={`px-2.5 py-1 rounded-md text-[10px] font-mono font-bold border ${
                getVerdictMeta(selectedItem.exposureVerdict).cls
              }`}
            >
              {getVerdictMeta(selectedItem.exposureVerdict).label}
            </span>
          </div>

          <div className="text-xs text-slate-300 leading-relaxed flex items-start gap-2 bg-slate-900/70 border border-slate-800 rounded-lg p-3">
            <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <p>{selectedItem.codeAnalysisSummary}</p>
          </div>

          {/* Audited Source Paths */}
          <div className="space-y-1.5">
            <div className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-400">
              Audited Source Files &amp; Entrypoints
            </div>
            <div className="flex flex-wrap gap-1.5">
              {selectedItem.sourcePaths.map((p) => (
                <code
                  key={p}
                  className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-900 text-cyan-300 border border-slate-800"
                >
                  {p}
                </code>
              ))}
            </div>
          </div>

          {/* Code / Patch / Policy Snippet */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono font-bold text-slate-300 flex items-center gap-1.5">
                <Code2 className="w-3.5 h-3.5 text-cyan-400" />
                {selectedItem.codeSnippetTitle}
              </span>
              <button
                type="button"
                onClick={() => handleCopyText(selectedItem.codeSnippet, `snip-${selectedItem.id}`)}
                className="px-2 py-1 rounded text-[11px] font-mono text-slate-300 hover:text-slate-100 bg-slate-900 border border-slate-800 inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === `snip-${selectedItem.id}` ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy Code</span>
                  </>
                )}
              </button>
            </div>
            <pre className="text-[11px] font-mono text-emerald-300 bg-slate-900/90 border border-slate-800 rounded-lg p-3 overflow-x-auto whitespace-pre leading-relaxed">
              {selectedItem.codeSnippet}
            </pre>
          </div>

          {/* Live Host Verification Command */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono font-bold text-slate-300 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-amber-400" />
                Host Verification Command
              </span>
              <button
                type="button"
                onClick={() =>
                  handleCopyText(selectedItem.verificationCommand, `cmd-${selectedItem.id}`)
                }
                className="px-2 py-1 rounded text-[11px] font-mono text-slate-300 hover:text-slate-100 bg-slate-900 border border-slate-800 inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === `cmd-${selectedItem.id}` ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy CLI</span>
                  </>
                )}
              </button>
            </div>
            <pre className="text-[11px] font-mono text-cyan-300 bg-slate-900/90 border border-slate-800 rounded-lg p-2.5 overflow-x-auto whitespace-pre-wrap break-all">
              {selectedItem.verificationCommand}
            </pre>
          </div>

          {/* Correlated Live Fleet Hosts */}
          <div className="space-y-2 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-cyan-400" />
                Correlated Active Fleet Nodes ({correlatedFleetHosts.length})
              </span>
              <span className="text-[11px] font-mono text-slate-500">
                Live Firewall &amp; EDR Inventory Match
              </span>
            </div>
            {correlatedFleetHosts.length === 0 ? (
              <p className="text-xs text-slate-500">
                No direct host OS match in the active firewall/EDR inventory for this codebase.
              </p>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {correlatedFleetHosts.slice(0, 6).map((host) => (
                  <div
                    key={host.id}
                    className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 flex items-center justify-between gap-2 text-xs font-mono"
                  >
                    <div className="min-w-0">
                      <div className="text-slate-100 font-semibold truncate">{host.name}</div>
                      <div className="text-[10px] text-slate-400 truncate">{host.platform}</div>
                    </div>
                    <span className="text-[10px] text-cyan-400 shrink-0">{host.kind}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Actionable Remediation Callout */}
          <div className="bg-cyan-950/25 border border-cyan-800/50 rounded-lg p-3 flex items-start gap-2 text-xs">
            {selectedItem.exposureVerdict === 'UNAFFECTED_ALT_LIBC' ? (
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            ) : selectedItem.exposureVerdict === 'VULNERABLE_DIRECT' ? (
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            ) : (
              <Shield className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            )}
            <div>
              <span className="font-mono font-bold text-slate-100 uppercase text-[11px] block">
                Operator Remediation &amp; Verification Guidance
              </span>
              <p className="text-slate-300 mt-0.5 leading-relaxed">
                {selectedItem.remediationGuidance}
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
