import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  FileText,
  Layers,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { AppNavTab } from './TopNav';

type IntegrationEra =
  | 'ALL'
  | 'LEGACY_UNDER_WARRANTY'
  | 'NEXTGEN_SOVEREIGN'
  | 'HYBRID_SIEM_BRIDGE';

type SiemRecipeKey = 'ELASTIC_ECS' | 'SPLUNK_HEC' | 'SENTINEL_ASIM' | 'QRADAR_JSON';

interface TechnologyIntegrationEntry {
  id: string;
  platform: string;
  era: Exclude<IntegrationEra, 'ALL'>;
  warrantyScope: string;
  warrantySafeIngestion: string;
  approvedControlPlane: string;
  prohibitedActions: string;
  rollbackSla: string;
  siemFormat: string;
  frameworks: string[];
}

const INTEGRATION_ENTRIES: TechnologyIntegrationEntry[] = [
  {
    id: 'cisco-asa-ftd',
    platform: 'Cisco ASA / Firepower FTD / IOS-XE',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'Cisco SmartNet & Hardware RMA',
    warrantySafeIngestion: 'Syslog-TLS (RFC 5424), IPFIX/NetFlow v9, Read-Only FMC REST API',
    approvedControlPlane: 'FMC Security Intelligence HTTPS EDL & eBGP RTBH peering',
    prohibitedActions: 'Installing unsigned agents or modifying binaries in FTD expert root shell',
    rollbackSla: '< 10 sec (EDL unlink / BGP withdraw)',
    siemFormat: 'Elastic ECS / Splunk HEC',
    frameworks: ['NIS2 Art. 21', 'DORA Art. 9', 'PCI-DSS v4.0.1'],
  },
  {
    id: 'fortinet-fortigate',
    platform: 'Fortinet FortiGate (FortiOS 6.x–7.x)',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'FortiCare Active Support & RMA',
    warrantySafeIngestion: 'FortiAnalyzer Syslog-TLS, sFlow, Read-Only REST API Token',
    approvedControlPlane: 'Native External Connector Threat Feed (HTTPS IP/Domain JSON)',
    prohibitedActions: 'Altering FortiOS filesystem or deploying uncertified inline shims',
    rollbackSla: '< 10 sec (Threat Feed disable)',
    siemFormat: 'Elastic ECS / QRadar LEEF',
    frameworks: ['NIS2', 'ANSSI RéCyF', 'ISO 27001 A.8.20'],
  },
  {
    id: 'juniper-srx-mx',
    platform: 'Juniper SRX / MX Series (Junos OS)',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'Juniper J-Care Hardware & TAC',
    warrantySafeIngestion: 'Structured Syslog-TLS, J-Flow (IPFIX), NETCONF over SSH',
    approvedControlPlane: 'Dynamic Address Feed & BGP FlowSpec (RFC 8955) / RPKI ROA',
    prohibitedActions: 'Loading unsigned FreeBSD binaries onto Junos Routing Engine',
    rollbackSla: '< 12 sec (commit rollback 1)',
    siemFormat: 'Splunk HEC / Sentinel ASIM',
    frameworks: ['LPM OIV', 'DORA Art. 10', 'RFC 6811'],
  },
  {
    id: 'checkpoint-gaia',
    platform: 'Check Point Quantum / Gaia OS',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'Check Point Enterprise Support',
    warrantySafeIngestion: 'cp_log_export (TLS 1.3), Read-Only Management Web API v1.9',
    approvedControlPlane: 'External IoC Feed (ioc_feeds) & Generic Data Center Objects',
    prohibitedActions: 'Unsupported kernel edits outside vendor clish/fwkern.conf parameters',
    rollbackSla: '< 15 sec (IoC feed revoke)',
    siemFormat: 'QRadar LEEF-JSON / ECS',
    frameworks: ['NIS2 Art. 21', 'ISO 27001'],
  },
  {
    id: 'ibm-zos-ibmi',
    platform: 'IBM z/OS Mainframe & IBM i (AS/400)',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'IBM Hardware Maintenance & S&S',
    warrantySafeIngestion: 'SMF Type 80/83/119 via IBM Z Common Data Provider (CDP) -> TLS JSON',
    approvedControlPlane: 'RACF / ACF2 / Top Secret approval workflow via certified REST bridge',
    prohibitedActions: 'Installing uncertified exits into z/OS APF-authorized libraries',
    rollbackSla: '< 30 sec (CDP stream pause)',
    siemFormat: 'Elastic ECS / QRadar JSON',
    frameworks: ['DORA Art. 11', 'PCI-DSS v4.0.1', 'SOX'],
  },
  {
    id: 'legacy-windows-ad',
    platform: 'Legacy Windows Server (2012 R2 ESU / 2016) & AD',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'Microsoft ESU & Unified Support',
    warrantySafeIngestion: 'Native Windows Event Forwarding (WEF) over WinRM/Kerberos -> SIEM',
    approvedControlPlane: 'Native GPO Firewall Policy & Kerberos krbtgt rotation cmdlets',
    prohibitedActions: 'Injecting unsigned kernel drivers or unsupported hooking DLLs in lsass.exe',
    rollbackSla: '< 15 sec (GPO unlink)',
    siemFormat: 'Microsoft Sentinel ASIM / ECS',
    frameworks: ['NIS2', 'ANSSI AD Tiering', 'ISO 27001'],
  },
  {
    id: 'ot-scada-plc',
    platform: 'OT / SCADA PLCs (Siemens S7, Schneider, Rockwell)',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'OEM Safety & SIL Certification (IEC 61508)',
    warrantySafeIngestion: 'Passive Optical TAP -> Out-of-Band DPI -> Hardware Data-Diode',
    approvedControlPlane: 'Upstream Purdue Level 3.5 DMZ Firewall block (zero active PLC scans)',
    prohibitedActions: 'Active vulnerability scanning, endpoint agents, or live PLC firmware edits',
    rollbackSla: '< 5 sec (DMZ policy revert)',
    siemFormat: 'Elastic ECS / Splunk HEC',
    frameworks: ['IEC 62443-3-3', 'NIS2 Energy/Water', 'LPM OIV'],
  },
  {
    id: 'thales-luna-hsm7',
    platform: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Cluster',
    era: 'LEGACY_UNDER_WARRANTY',
    warrantyScope: 'Open-Source HSM (Nitrokey NetHSM) FIPS 140-3 Level 3 Tamper Seal',
    warrantySafeIngestion: 'Read-Only NTLS/REST audit log export & SNMPv3 AuthPriv health traps',
    approvedControlPlane: 'Dual-custody PED / 2-of-3 Quorum crypto policy enforcement',
    prohibitedActions: 'Breaking physical tamper seal, altering OS, or exporting raw private keys',
    rollbackSla: 'N/A (Immutable Audit Plane)',
    siemFormat: 'Elastic ECS / DORA Vault',
    frameworks: ['ANSSI PQC Phase 2', 'eIDAS', 'DORA Art. 9'],
  },
  {
    id: 'linux-ebpf-cilium',
    platform: 'Linux eBPF / XDP & Cilium / Tetragon',
    era: 'NEXTGEN_SOVEREIGN',
    warrantyScope: 'Kernel-Native Sovereign Open Source',
    warrantySafeIngestion: 'eBPF Ring-Buffer Telemetry, Cilium Hubble gRPC, OpenTelemetry OTLP',
    approvedControlPlane: 'Line-rate XDP IP/CIDR drop maps & CiliumNetworkPolicy CRDs',
    prohibitedActions: 'Loading unverified eBPF bytecode bypassing kernel verifier',
    rollbackSla: '< 1 sec (BPF map atomic swap)',
    siemFormat: 'Elastic ECS / OTLP JSON',
    frameworks: ['NIS2', 'DORA', 'CNCF Cloud Native'],
  },
  {
    id: 'openbsd-freebsd-pf',
    platform: 'OpenBSD PF & FreeBSD IPFW / OpenBGPD',
    era: 'NEXTGEN_SOVEREIGN',
    warrantyScope: 'Sovereign BSD Audited Core',
    warrantySafeIngestion: 'Structured pflog JSON stream, bgpctl RIB/RPKI telemetry',
    approvedControlPlane: 'Atomic pfctl table replacement & OpenBGPD prefix-list / RPKI drop',
    prohibitedActions: 'Disabling RPKI rpki-client validation on external BGP sessions',
    rollbackSla: '< 2 sec (pfctl anchor flush)',
    siemFormat: 'Elastic ECS / Splunk HEC',
    frameworks: ['ANSSI', 'RFC 6811 RPKI', 'LPM OIV'],
  },
  {
    id: 'vmware-nsxt-avi',
    platform: 'VMware NSX-T 4.2 (DFW + ATP) & Avi WAF',
    era: 'NEXTGEN_SOVEREIGN',
    warrantyScope: 'Broadcom VMware Enterprise SLA',
    warrantySafeIngestion: 'NSX Intelligence flow telemetry, Syslog-TLS, Policy Manager REST',
    approvedControlPlane: 'Certified NSGroup IPSet Policy API & Avi WAF Bot/IP Groups',
    prohibitedActions: 'Direct ESXi hypervisor host firewall mutation outside NSX Manager',
    rollbackSla: '< 8 sec (NSGroup revision restore)',
    siemFormat: 'Splunk HEC / Sentinel ASIM',
    frameworks: ['DORA Art. 9', 'NIS2', 'PCI-DSS v4.0.1'],
  },
  {
    id: 'pqc-ztna-siem-bus',
    platform: 'AegisCore Hybrid Mediation Bus & Automated BGP-SIEM Bridge',
    era: 'HYBRID_SIEM_BRIDGE',
    warrantyScope: 'Zero-Void Certified Mediation Layer',
    warrantySafeIngestion: 'Aggregates Legacy TAP/Syslog-TLS + Next-Gen OTLP + Automated ASN/BGP Sweep',
    approvedControlPlane: 'SHA-256 Sealed SIEM Compliance JSON Push + Least-Privilege EDL Broker',
    prohibitedActions: 'Forwarding unauthenticated plaintext Syslog UDP across untrusted WANs',
    rollbackSla: '< 5 sec (Collector pipeline drain)',
    siemFormat: 'ECS 8.11 / HEC / ASIM / QRadar',
    frameworks: ['NIS2', 'DORA', 'ANSSI', 'LPM OIV', 'ISO 27001'],
  },
];

const WARRANTY_GUARDRAILS = [
  {
    rule: 'Zero Appliance Kernel or Firmware Modification',
    safe: 'Consume telemetry out-of-band via Syslog-TLS RFC 5424, IPFIX, SNMPv3 AuthPriv, or vendor REST APIs.',
    prohibited: 'Never install custom agents, unlock expert root shells, or patch vendor binaries on OEM boxes.',
  },
  {
    rule: 'Passive Wire Visibility for OT & Safety-Rated Assets',
    safe: 'Tap fiber/copper via passive optical TAPs and unidirectional hardware data-diodes into out-of-band DPI.',
    prohibited: 'Never run active port scans against SIL-certified PLCs or insert uncertified inline bridges.',
  },
  {
    rule: 'Vendor-Certified Enforcement Only (EDL / BGP / API)',
    safe: 'Publish ThreatIntelFeed IOCs through native HTTPS External Dynamic Lists, BGP RTBH, or Policy APIs.',
    prohibited: 'Never edit internal appliance databases directly or bypass vendor commit/rollback managers.',
  },
  {
    rule: 'Cryptographically Verified SIEM Compliance Ingestion',
    safe: 'Export SHA-256 sealed JSON payloads carrying warranty_safe_siem_ingestion and BGP carrier enrichment.',
    prohibited: 'Never strip integrity hashes or transmit unencrypted UDP/514 compliance logs over shared networks.',
  },
];

const SIEM_RECIPES: Record<
  SiemRecipeKey,
  { label: string; endpointNote: string; snippet: string }
> = {
  ELASTIC_ECS: {
    label: 'Elastic ECS 8.11',
    endpointNote: 'Ingests SHA-256 sealed JSON + automated_bgp_carrier_telemetry into logs-aegiscore.cti-default.',
    snippet: `curl -X POST "https://siem-elastic.corp.internal:9200/logs-aegiscore.cti-default/_doc" \\
  -H "Authorization: ApiKey \${ELASTIC_INGEST_API_KEY}" \\
  -H "Content-Type: application/json" \\
  --data-binary @aegiscore_siem_elastic_ecs_compliance_all_YYYY-MM-DD.json`,
  },
  SPLUNK_HEC: {
    label: 'Splunk HEC JSON',
    endpointNote: 'Wraps ThreatIntelFeed compliance JSON for zero-agent Splunk HTTP Event Collector ingestion.',
    snippet: `curl -X POST "https://splunk-hec.corp.internal:8088/services/collector/event" \\
  -H "Authorization: Splunk \${SPLUNK_HEC_TOKEN}" \\
  -H "Content-Type: application/json" \\
  -d "{\\"sourcetype\\":\\"aegiscore:cti:compliance\\",\\"index\\":\\"secops_cti\\",\\"event\\":\$(cat aegiscore_siem_splunk_hec_compliance_all_YYYY-MM-DD.json)}"`,
  },
  SENTINEL_ASIM: {
    label: 'Microsoft Sentinel ASIM',
    endpointNote: 'Streams into Azure Monitor Logs Ingestion API (DCR) preserving warranty_safe_siem_ingestion attestation.',
    snippet: `curl -X POST "\${SENTINEL_DCE_ENDPOINT}/dataCollectionRules/\${DCR_IMMUTABLE_ID}/streams/Custom-AegisCoreCTI_CL?api-version=2023-01-01" \\
  -H "Authorization: Bearer \${AZURE_ACCESS_TOKEN}" \\
  -H "Content-Type: application/json" \\
  --data-binary @aegiscore_siem_sentinel_asim_compliance_all_YYYY-MM-DD.json`,
  },
  QRADAR_JSON: {
    label: 'IBM QRadar LEEF-JSON',
    endpointNote: 'Bulk-loads verified ThreatIntelFeed IOCs and RPKI/ASN origin metadata into QRadar Reference Sets.',
    snippet: `curl -X POST "https://qradar.corp.internal/api/reference_data/sets/bulk_load/AegisCore_WarrantySafe_CTI" \\
  -H "SEC: \${QRADAR_AUTH_TOKEN}" \\
  -H "Content-Type: application/json" \\
  --data-binary @aegiscore_siem_qradar_json_compliance_all_YYYY-MM-DD.json`,
  },
};

const SIGNOFF_STEPS = [
  'Recorded OEM Service Contract / RMA ID and verified vendor-supported firmware baseline',
  'Provisioned dedicated least-privilege read-only API, SNMPv3 AuthPriv, or Syslog-TLS credentials',
  'Confirmed appliance_kernel_modification: false and ZERO_VOID_COMPLIANT envelope in SIEM export',
  'Validated < 15-second rollback via HTTPS EDL revocation or BGP RTBH community withdrawal',
  'Archived SHA-256 SIEM JSON compliance receipt inside the DORA/NIS2 Evidence Vault',
];

interface LegacyNextGenWarrantyIntegrationGuideProps {
  onNavigateTab?: (tab: AppNavTab) => void;
}

export const LegacyNextGenWarrantyIntegrationGuide: React.FC<
  LegacyNextGenWarrantyIntegrationGuideProps
> = ({ onNavigateTab }) => {
  const [eraFilter, setEraFilter] = useState<IntegrationEra>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedEntryId, setSelectedEntryId] = useState<string>(INTEGRATION_ENTRIES[0].id);
  const [activeSiemRecipe, setActiveSiemRecipe] = useState<SiemRecipeKey>('ELASTIC_ECS');
  const [copiedRecipe, setCopiedRecipe] = useState<boolean>(false);
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({
    0: true,
    1: true,
    2: true,
  });
  const [downloadNotice, setDownloadNotice] = useState<string | null>(null);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return INTEGRATION_ENTRIES.filter((entry) => {
      const eraOk = eraFilter === 'ALL' || entry.era === eraFilter;
      const queryOk =
        !q ||
        entry.platform.toLowerCase().includes(q) ||
        entry.warrantyScope.toLowerCase().includes(q) ||
        entry.warrantySafeIngestion.toLowerCase().includes(q) ||
        entry.approvedControlPlane.toLowerCase().includes(q) ||
        entry.frameworks.some((fw) => fw.toLowerCase().includes(q));
      return eraOk && queryOk;
    });
  }, [eraFilter, searchQuery]);

  const selectedEntry = useMemo(
    () =>
      filteredEntries.find((item) => item.id === selectedEntryId) ||
      filteredEntries[0] ||
      INTEGRATION_ENTRIES[0],
    [filteredEntries, selectedEntryId]
  );

  const completedChecklistCount = useMemo(
    () => SIGNOFF_STEPS.filter((_, idx) => Boolean(checkedSteps[idx])).length,
    [checkedSteps]
  );

  const handleCopyRecipe = () => {
    navigator.clipboard.writeText(SIEM_RECIPES[activeSiemRecipe].snippet);
    setCopiedRecipe(true);
    setTimeout(() => setCopiedRecipe(false), 2000);
  };

  const handleDownloadRunbookMarkdown = () => {
    const lines = [
      '# AegisCore Legacy (Under Active OEM Warranty) & Next-Gen Integration Runbook',
      `Generated UTC: ${new Date().toISOString()}`,
      `OEM Warranty Mode: ZERO_VOID_COMPLIANT (Passive TAP, Syslog-TLS, IPFIX & Certified Vendor APIs Only)`,
      '',
      '## 1. OEM Warranty Guardrails',
      ...WARRANTY_GUARDRAILS.map(
        (g) => `- **${g.rule}**\n  - Permitted: ${g.safe}\n  - Prohibited: ${g.prohibited}`
      ),
      '',
      '## 2. Technology Integration Matrix',
      ...filteredEntries.map(
        (e) =>
          `### ${e.platform} (${e.era})\n- **Warranty Scope:** ${e.warrantyScope}\n- **Warranty-Safe Ingestion:** ${e.warrantySafeIngestion}\n- **Approved Control Plane:** ${e.approvedControlPlane}\n- **Prohibited Actions:** ${e.prohibitedActions}\n- **Rollback SLA:** ${e.rollbackSla}\n- **SIEM Target:** ${e.siemFormat}\n- **Compliance:** ${e.frameworks.join(', ')}\n`
      ),
      '## 3. Pre-Deployment Warranty Sign-Off Checklist',
      ...SIGNOFF_STEPS.map((s, idx) => `- [${checkedSteps[idx] ? 'x' : ' '}] ${s}`),
    ].join('\n');

    const blob = new Blob([lines], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_legacy_nextgen_warranty_runbook_${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDownloadNotice(`Downloaded Markdown runbook (${filteredEntries.length} platforms).`);
    setTimeout(() => setDownloadNotice(null), 3500);
  };

  const handleDownloadSpecJson = () => {
    const spec = {
      schema_version: 'aegiscore.warranty_integration_spec.v1',
      exported_at_utc: new Date().toISOString(),
      oem_warranty_contract: 'ZERO_VOID_COMPLIANT',
      appliance_kernel_modification: false,
      active_filter: eraFilter,
      checklist_completion: `${completedChecklistCount}/${SIGNOFF_STEPS.length}`,
      guardrails: WARRANTY_GUARDRAILS,
      integrations: filteredEntries,
    };
    const blob = new Blob([JSON.stringify(spec, null, 2)], {
      type: 'application/json;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_warranty_integration_spec_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDownloadNotice(`Exported JSON integration specification (${filteredEntries.length} platforms).`);
    setTimeout(() => setDownloadNotice(null), 3500);
  };

  return (
    <div className="space-y-6">
      {/* Executive Header */}
      <section className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>Legacy (Under Active OEM Warranty) &amp; Next-Gen Integration Architecture</span>
              <span className="text-slate-600">·</span>
              <span className="text-emerald-400">Zero-Void OEM Contract Compliant</span>
            </div>
            <h2 className="text-lg font-bold text-slate-100">
              Unite Brownfield OEM-Warranted Infrastructure with Next-Gen eBPF, PQC &amp; SIEM Pipelines
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Standardized engineering documentation for onboarding legacy perimeter appliances,
              mainframes, FIPS 140-3 HSMs, and SIL-certified OT/SCADA controllers without breaching
              OEM hardware seals or support SLAs—bridged seamlessly into modern eBPF, NSX-T,
              automated ASN/BGP carrier telemetry, and SHA-256 sealed SIEM JSON ingestion.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadRunbookMarkdown}
              className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
            >
              <FileText className="w-3.5 h-3.5 shrink-0" />
              <span>Download Runbook (.md)</span>
            </button>
            <button
              type="button"
              onClick={handleDownloadSpecJson}
              className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
            >
              <FileJson className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
              <span>Export Spec (.json)</span>
            </button>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('threat_intel')}
                className="px-3 py-1.5 rounded-lg bg-emerald-950/70 hover:bg-emerald-900/70 border border-emerald-700/80 text-emerald-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <span>Open SIEM JSON &amp; BGP Tool</span>
                <ArrowRight className="w-3.5 h-3.5 shrink-0" />
              </button>
            )}
          </div>
        </div>

        {downloadNotice && (
          <div className="p-2.5 rounded-lg bg-emerald-950/40 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{downloadNotice}</span>
          </div>
        )}

        {/* 4 Key Architectural Metrics */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
            <div className="text-[11px] font-mono text-slate-400">Legacy Platforms Covered</div>
            <div className="text-lg font-mono font-bold text-slate-100 mt-0.5 tabular-nums">
              8 OEM Families
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              SmartNet, FortiCare, J-Care, IBM, OT SIL
            </div>
          </div>
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
            <div className="text-[11px] font-mono text-slate-400">Appliance Kernel Edits</div>
            <div className="text-lg font-mono font-bold text-emerald-400 mt-0.5 tabular-nums">
              0 (Zero-Void)
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              Passive TAP, Syslog-TLS &amp; Certified APIs
            </div>
          </div>
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
            <div className="text-[11px] font-mono text-slate-400">Rollback Window</div>
            <div className="text-lg font-mono font-bold text-cyan-300 mt-0.5 tabular-nums">
              &lt; 15 Seconds
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              EDL unlink or BGP RTBH withdrawal
            </div>
          </div>
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
            <div className="text-[11px] font-mono text-slate-400">Warranty Sign-Off Ready</div>
            <div className="text-lg font-mono font-bold text-slate-100 mt-0.5 tabular-nums">
              {completedChecklistCount}/{SIGNOFF_STEPS.length} Controls
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              NIS2, DORA, ANSSI &amp; LPM OIV aligned
            </div>
          </div>
        </div>
      </section>

      {/* OEM Warranty Preservation Guardrails */}
      <section className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
          <Lock className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>OEM Warranty Preservation Guardrails (Permitted vs. Prohibited)</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {WARRANTY_GUARDRAILS.map((item) => (
            <div
              key={item.rule}
              className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2"
            >
              <div className="text-xs font-mono font-semibold text-slate-100">{item.rule}</div>
              <div className="text-[11px] text-emerald-300 leading-relaxed">
                <span className="font-mono font-bold text-emerald-400">PERMITTED: </span>
                {item.safe}
              </div>
              <div className="text-[11px] text-rose-300 leading-relaxed">
                <span className="font-mono font-bold text-rose-400">PROHIBITED: </span>
                {item.prohibited}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Filterable Legacy & Next-Gen Integration Matrix */}
      <section className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
            <Layers className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Legacy &amp; Next-Gen Technology Integration Matrix ({filteredEntries.length})</span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono">
              {(
                [
                  { id: 'ALL', label: 'All Platforms' },
                  { id: 'LEGACY_UNDER_WARRANTY', label: 'Legacy (Under Warranty)' },
                  { id: 'NEXTGEN_SOVEREIGN', label: 'Next-Gen Sovereign' },
                  { id: 'HYBRID_SIEM_BRIDGE', label: 'Hybrid SIEM Bridge' },
                ] as { id: IntegrationEra; label: string }[]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setEraFilter(tab.id)}
                  className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                    eraFilter === tab.id
                      ? 'bg-cyan-950 text-cyan-300 font-semibold border border-cyan-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative min-w-[200px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter vendor, protocol, NIS2..."
                aria-label="Filter integration matrix by vendor, protocol, or framework"
                className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-8 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-xl">
          <table className="w-full text-left border-collapse text-xs font-mono">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px]">
                <th className="py-2.5 px-3 font-medium">Platform / Asset Class</th>
                <th className="py-2.5 px-3 font-medium">Warranty / Support Scope</th>
                <th className="py-2.5 px-3 font-medium">Warranty-Safe Telemetry Ingestion</th>
                <th className="py-2.5 px-3 font-medium">Rollback SLA</th>
                <th className="py-2.5 px-3 font-medium">SIEM Pipeline</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredEntries.map((entry) => {
                const isSelected = selectedEntry.id === entry.id;
                const eraLabel =
                  entry.era === 'LEGACY_UNDER_WARRANTY'
                    ? 'Legacy OEM'
                    : entry.era === 'NEXTGEN_SOVEREIGN'
                      ? 'Next-Gen'
                      : 'Hybrid Bridge';
                const eraColor =
                  entry.era === 'LEGACY_UNDER_WARRANTY'
                    ? 'text-amber-300'
                    : entry.era === 'NEXTGEN_SOVEREIGN'
                      ? 'text-cyan-300'
                      : 'text-emerald-300';
                return (
                  <tr
                    key={entry.id}
                    onClick={() => setSelectedEntryId(entry.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/30' : 'hover:bg-slate-950/70'
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <div className="text-slate-100 font-semibold">{entry.platform}</div>
                      <div className={`text-[10px] mt-0.5 ${eraColor}`}>{eraLabel}</div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 text-[11px]">
                      {entry.warrantyScope}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 text-[11px]">
                      {entry.warrantySafeIngestion}
                    </td>
                    <td className="py-2.5 px-3 text-emerald-300 text-[11px] whitespace-nowrap tabular-nums">
                      {entry.rollbackSla}
                    </td>
                    <td className="py-2.5 px-3 text-indigo-300 text-[11px] whitespace-nowrap">
                      {entry.siemFormat}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Selected Platform Deep-Dive Inspector */}
        {selectedEntry && (
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono text-cyan-400 font-semibold flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 shrink-0" />
                <span>Approved Policy &amp; Containment Plane</span>
              </div>
              <p className="text-xs text-slate-200 leading-relaxed">
                {selectedEntry.approvedControlPlane}
              </p>
              <div className="text-[11px] font-mono text-slate-400 pt-1">
                Frameworks: <span className="text-slate-200">{selectedEntry.frameworks.join(' · ')}</span>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-[11px] font-mono text-rose-400 font-semibold flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                <span>Strictly Prohibited (Voids OEM Warranty)</span>
              </div>
              <p className="text-xs text-rose-200/90 leading-relaxed">
                {selectedEntry.prohibitedActions}
              </p>
            </div>

            <div className="space-y-1.5">
              <div className="text-[11px] font-mono text-emerald-400 font-semibold flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span>Deterministic Rollback &amp; SIEM Target</span>
              </div>
              <p className="text-xs text-slate-200 leading-relaxed">
                Rollback SLA: <span className="font-mono text-emerald-300">{selectedEntry.rollbackSla}</span>
              </p>
              <p className="text-xs text-slate-400 leading-relaxed">
                Target SIEM Ingestion: <span className="font-mono text-indigo-300">{selectedEntry.siemFormat}</span>
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Warranty-Safe SIEM JSON Ingestion Recipes & Pre-Deployment Sign-Off */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
              <Terminal className="w-4 h-4 text-indigo-400 shrink-0" />
              <span>Warranty-Safe SIEM JSON Compliance Ingestion Recipes</span>
            </div>
            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono">
              {(Object.keys(SIEM_RECIPES) as SiemRecipeKey[]).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setActiveSiemRecipe(key)}
                  className={`px-2 py-1 rounded transition-colors whitespace-nowrap cursor-pointer ${
                    activeSiemRecipe === key
                      ? 'bg-indigo-950 text-indigo-200 font-semibold border border-indigo-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {SIEM_RECIPES[key].label}
                </button>
              ))}
            </div>
          </div>

          <p className="text-xs text-slate-400">
            {SIEM_RECIPES[activeSiemRecipe].endpointNote}
          </p>

          <div className="relative rounded-xl bg-slate-950 border border-slate-800 p-3.5">
            <button
              type="button"
              onClick={handleCopyRecipe}
              className="absolute top-2.5 right-2.5 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 cursor-pointer"
            >
              {copiedRecipe ? (
                <>
                  <Check className="w-3 h-3 text-emerald-400" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3 text-cyan-400" />
                  <span>Copy Command</span>
                </>
              )}
            </button>
            <pre className="text-[11px] font-mono text-cyan-200 overflow-x-auto pr-28 leading-relaxed">
              <code>{SIEM_RECIPES[activeSiemRecipe].snippet}</code>
            </pre>
          </div>

          <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center justify-between gap-2 pt-1">
            <span>
              Reference Spec: <span className="text-slate-200">docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md</span>
            </span>
            <button
              type="button"
              onClick={handleDownloadRunbookMarkdown}
              className="text-cyan-400 hover:text-cyan-300 underline inline-flex items-center gap-1 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>Save Offline Runbook</span>
            </button>
          </div>
        </section>

        <section className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Pre-Deployment OEM Warranty Sign-Off</span>
            </div>
            <span className="text-xs font-mono text-emerald-400 font-semibold tabular-nums">
              {completedChecklistCount}/{SIGNOFF_STEPS.length}
            </span>
          </div>

          <div className="space-y-2">
            {SIGNOFF_STEPS.map((step, idx) => {
              const checked = Boolean(checkedSteps[idx]);
              return (
                <label
                  key={step}
                  className={`flex items-start gap-2.5 p-2.5 rounded-lg border text-xs cursor-pointer transition-colors ${
                    checked
                      ? 'bg-emerald-950/25 border-emerald-800/70 text-slate-100'
                      : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() =>
                      setCheckedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }))
                    }
                    className="mt-0.5 accent-emerald-400 cursor-pointer"
                  />
                  <span className="leading-relaxed">{step}</span>
                </label>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
};
