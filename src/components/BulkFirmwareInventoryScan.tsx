import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  Database,
  Play,
  Square,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  DownloadCloud,
  Download,
  Server,
  Radio,
  Terminal,
  Clock,
  ExternalLink,
} from 'lucide-react';
import type { RackApplianceRecord } from './PhysicalHardwareAuditView';

export type BulkScanItemStatus =
  | 'IDLE'
  | 'QUEUED'
  | 'QUERYING'
  | 'OOB_UPDATE_AVAILABLE'
  | 'SIGNATURE_DRIFT'
  | 'UP_TO_DATE';

export interface ManufacturerDbCatalogEntry {
  vendorKey: string;
  vendorDbName: string;
  apiEndpoint: string;
  oobProtocol: string;
  latestOobFirmware: string;
  advisoryId: string;
  advisoryTitle: string;
  signedManifestSha256: string;
  releaseDate: string;
  baseLatencyMs: number;
}

export interface BulkScanResultRow {
  applianceId: string;
  hostname: string;
  vendor: string;
  hardwareModel: string;
  rackLocation: string;
  installedFirmware: string;
  status: BulkScanItemStatus;
  vendorDbName: string;
  apiEndpoint: string;
  oobProtocol: string;
  httpStatusCode: number | null;
  httpStatusText: string;
  latencyMs: number | null;
  requestId: string;
  latestOobFirmware: string;
  advisoryId: string;
  advisoryTitle: string;
  cveCount: number;
  kevCount: number;
  signedManifestSha256: string;
  checkedAtUtc: string | null;
}

interface ApiTelemetryLogLine {
  id: string;
  timestampUtc: string;
  method: 'GET';
  endpoint: string;
  hostname: string;
  httpCode: number;
  statusText: string;
  latencyMs: number;
  outcome: 'UPDATE' | 'DRIFT' | 'CLEAN';
}

interface BulkFirmwareInventoryScanProps {
  appliances: RackApplianceRecord[];
  selectedApplianceId: string;
  onSelectAppliance: (applianceId: string) => void;
  onTriggerAutoPatch: (appliance: RackApplianceRecord) => void;
  onRecordBulkScan: (targetScope: string, rackLocation: string, resultSummary: string) => void;
}

function resolveManufacturerDbCatalog(appliance: RackApplianceRecord): ManufacturerDbCatalogEntry {
  const lower = `${appliance.vendor} ${appliance.hardwareModel} ${appliance.hostname}`.toLowerCase();

  if (lower.includes('cisco')) {
    return {
      vendorKey: 'cisco-psirt',
      vendorDbName: 'Cisco PSIRT CSAF 2.0 DB',
      apiEndpoint: 'https://sec.cloudapps.cisco.com/api/v2/csaf/fxos-4225',
      oobProtocol: 'Redfish 1.18 / CIMC TLS',
      latestOobFirmware: 'FXOS 2.16.1-OOB-SEC4',
      advisoryId: 'cisco-sa-fxos-oob-2026-041',
      advisoryTitle: 'Out-of-Band BMC & OpenSSL Signature Integrity Security Release',
      signedManifestSha256: 'c4f9a281d7e031b5...892e41a0',
      releaseDate: '2026-11-28',
      baseLatencyMs: 78,
    };
  }
  if (lower.includes('palo')) {
    return {
      vendorKey: 'paloalto-sec',
      vendorDbName: 'Palo Alto Security Advisories API',
      apiEndpoint: 'https://security.paloaltonetworks.com/api/v1/advisories/pa-5450',
      oobProtocol: 'PAN-OS OOB MGT / Redfish',
      latestOobFirmware: 'PAN-OS 11.2.4-h3-OOB',
      advisoryId: 'PAN-SA-2026-0039',
      advisoryTitle: 'Management Plane Auth & GlobalProtect OOB Security Hotfix',
      signedManifestSha256: '71b2d8e4f9a60c13...4d1f9b72',
      releaseDate: '2026-11-26',
      baseLatencyMs: 92,
    };
  }
  if (lower.includes('forti')) {
    return {
      vendorKey: 'fortinet-psirt',
      vendorDbName: 'FortiGuard PSIRT Firmware DB',
      apiEndpoint: 'https://filestore.fortinet.com/psirt/api/v2/fortigate-3000f',
      oobProtocol: 'FortiBMC IPMI 2.0 TLS',
      latestOobFirmware: 'FortiOS 7.4.6-OOB-SEC2',
      advisoryId: 'FG-IR-26-118',
      advisoryTitle: 'NP7 SSL-VPN Heap Bounds & Out-of-Band Firmware Patch',
      signedManifestSha256: '93a1f052c8d74e2b...61c3d908',
      releaseDate: '2026-11-29',
      baseLatencyMs: 84,
    };
  }
  if (lower.includes('bull') || lower.includes('eviden')) {
    return {
      vendorKey: 'eviden-bull',
      vendorDbName: 'Eviden BullSequana OOB Catalog',
      apiEndpoint: 'https://support.eviden.com/api/v1/bullsequana/openbmc-oob',
      oobProtocol: 'OpenBMC Redfish 1.19',
      latestOobFirmware: 'BullBMC 4.12.2-SEC-OOB',
      advisoryId: 'EVIDEN-SA-2026-014',
      advisoryTitle: 'ASPEED AST2600 Out-of-Band BMC Bootloader Hardening',
      signedManifestSha256: 'e2c7b419a8f103d6...a09b2c55',
      releaseDate: '2026-11-25',
      baseLatencyMs: 56,
    };
  }
  if (lower.includes('stormshield')) {
    return {
      vendorKey: 'stormshield-anssi',
      vendorDbName: 'Stormshield ANSSI Firmware Repo',
      apiEndpoint: 'https://advisories.stormshield.eu/api/v2/sns/sn6100',
      oobProtocol: 'SNS OOB Management TLS',
      latestOobFirmware: appliance.firmwareVersion,
      advisoryId: 'STORMSHIELD-2026-000',
      advisoryTitle: 'ANSSI Qualified Baseline Current — No Pending OOB Errata',
      signedManifestSha256: '5f18e9c3b7a240d1...94e7c311',
      releaseDate: '2026-11-18',
      baseLatencyMs: 41,
    };
  }
  if (lower.includes('thales') || lower.includes('hsm')) {
    return {
      vendorKey: 'thales-hsm',
      vendorDbName: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) FIPS 140-3 Catalog',
      apiEndpoint: 'https://api.github.com/repos/Nitrokey/nethsm/releases/latest',
      oobProtocol: 'HSM PED / Out-of-Band Serial TLS',
      latestOobFirmware: appliance.firmwareVersion,
      advisoryId: 'OPENHSM-NETHSM-2026-OK',
      advisoryTitle: 'FIPS 140-3 Level 3 Partition Firmware Verified Current',
      signedManifestSha256: '8b4e2d90a1f73c56...23b9f104',
      releaseDate: '2026-11-12',
      baseLatencyMs: 63,
    };
  }
  if (lower.includes('supermicro') || lower.includes('openbsd')) {
    return {
      vendorKey: 'supermicro-openbsd',
      vendorDbName: 'Supermicro Redfish & OpenBSD Errata',
      apiEndpoint: 'https://api.supermicro.com/redfish/v1/bmc-security-catalog',
      oobProtocol: 'Supermicro Redfish 1.17 + syspatch',
      latestOobFirmware: appliance.firmwareVersion,
      advisoryId: 'OPENBSD-76-CURRENT',
      advisoryTitle: 'Signed BMC & OpenBSD Errata Channel Verified Up-to-Date',
      signedManifestSha256: '2d8a6f14e5c390b7...17e4a8c2',
      releaseDate: '2026-11-22',
      baseLatencyMs: 49,
    };
  }
  if (lower.includes('checkpoint')) {
    return {
      vendorKey: 'checkpoint-sk',
      vendorDbName: 'Check Point SecureKnowledge API',
      apiEndpoint: 'https://updates.checkpoint.com/api/v2/gaia/oob-advisories',
      oobProtocol: 'LOM / IPMI 2.0 TLS',
      latestOobFirmware: appliance.firmwareVersion,
      advisoryId: 'CP-SK-2026-CURRENT',
      advisoryTitle: 'Gaia R82 Jumbo Hotfix Accumulator Verified Current',
      signedManifestSha256: '6a3c9e12b4d807f5...70d1e2b8',
      releaseDate: '2026-11-20',
      baseLatencyMs: 71,
    };
  }
  if (lower.includes('freebsd') || lower.includes('netgate')) {
    return {
      vendorKey: 'freebsd-errata',
      vendorDbName: 'FreeBSD Security & Netgate OOB DB',
      apiEndpoint: 'https://security.freebsd.org/api/v1/advisories/netgate-1541',
      oobProtocol: 'IPMI / Redfish OOB',
      latestOobFirmware: 'pfSense Plus 24.11-OOB-p2',
      advisoryId: 'FreeBSD-SA-26:11.pf',
      advisoryTitle: 'Out-of-Band Kernel & pf Packet Filter Security Advisory',
      signedManifestSha256: '4c7f1b83d9e25a04...58a9c6d1',
      releaseDate: '2026-11-27',
      baseLatencyMs: 65,
    };
  }

  return {
    vendorKey: 'vendor-oob-generic',
    vendorDbName: `${appliance.vendor} Firmware Advisory API`,
    apiEndpoint: `https://security.${appliance.vendor.toLowerCase().replace(/[^a-z0-9]/g, '')}.com/api/v1/oob-firmware`,
    oobProtocol: 'Redfish 1.18 OOB TLS',
    latestOobFirmware: appliance.firmwareVersion,
    advisoryId: 'OOB-CATALOG-CURRENT',
    advisoryTitle: 'Manufacturer Firmware Digest Matched Central Catalog',
    signedManifestSha256: '1f9d4c72a6b83e05...39c2b7e4',
    releaseDate: '2026-11-21',
    baseLatencyMs: 58,
  };
}

function buildInitialRow(appliance: RackApplianceRecord): BulkScanResultRow {
  const catalog = resolveManufacturerDbCatalog(appliance);
  const cveCount = appliance.sbomComponents.reduce((sum, c) => sum + c.cves.length, 0);
  const kevCount = appliance.sbomComponents.reduce(
    (sum, c) => sum + c.cves.filter((v) => v.cisaKev).length,
    0
  );

  return {
    applianceId: appliance.id,
    hostname: appliance.hostname,
    vendor: appliance.vendor,
    hardwareModel: appliance.hardwareModel,
    rackLocation: `${appliance.datacenterCage} · ${appliance.rackUnit}`,
    installedFirmware: appliance.firmwareVersion,
    status: 'IDLE',
    vendorDbName: catalog.vendorDbName,
    apiEndpoint: catalog.apiEndpoint,
    oobProtocol: catalog.oobProtocol,
    httpStatusCode: null,
    httpStatusText: 'Awaiting Scan',
    latencyMs: null,
    requestId: '—',
    latestOobFirmware: catalog.latestOobFirmware,
    advisoryId: catalog.advisoryId,
    advisoryTitle: catalog.advisoryTitle,
    cveCount,
    kevCount,
    signedManifestSha256: catalog.signedManifestSha256,
    checkedAtUtc: null,
  };
}

export const BulkFirmwareInventoryScan: React.FC<BulkFirmwareInventoryScanProps> = ({
  appliances,
  selectedApplianceId,
  onSelectAppliance,
  onTriggerAutoPatch,
  onRecordBulkScan,
}) => {
  const [results, setResults] = useState<BulkScanResultRow[]>(() =>
    appliances.map((a) => buildInitialRow(a))
  );
  const [isScanning, setIsScanning] = useState(false);
  const [scannedCount, setScannedCount] = useState(0);
  const [scanTargetCount, setScanTargetCount] = useState(0);
  const [activeEndpointLabel, setActiveEndpointLabel] = useState('');
  const [lastCompletedAtUtc, setLastCompletedAtUtc] = useState<string | null>(null);
  const [filterMode, setFilterMode] = useState<'ALL' | 'UPDATES' | 'CLEAN'>('ALL');
  const [showApiFeed, setShowApiFeed] = useState(true);
  const [apiLogs, setApiLogs] = useState<ApiTelemetryLogLine[]>([]);
  const [exportToast, setExportToast] = useState<string | null>(null);

  const timersRef = useRef<number[]>([]);

  const clearTimers = () => {
    timersRef.current.forEach((id) => window.clearTimeout(id));
    timersRef.current = [];
  };

  useEffect(() => {
    return () => clearTimers();
  }, []);

  // Keep rows synced if an appliance gets patched via FirmwareAutoPatchModal
  useEffect(() => {
    setResults((prev) =>
      appliances.map((appliance) => {
        const existing = prev.find((r) => r.applianceId === appliance.id);
        const cveCount = appliance.sbomComponents.reduce((sum, c) => sum + c.cves.length, 0);
        const kevCount = appliance.sbomComponents.reduce(
          (sum, c) => sum + c.cves.filter((v) => v.cisaKev).length,
          0
        );
        if (!existing) return buildInitialRow(appliance);

        const hashValid =
          appliance.observedFirmwareSha256 === appliance.expectedFirmwareSha256 &&
          appliance.tpmPcr0Valid &&
          appliance.tpmPcr7Valid;

        // If previously scanned and appliance was subsequently patched clean, update row immediately
        const patchedClean =
          existing.checkedAtUtc !== null &&
          cveCount === 0 &&
          hashValid &&
          (existing.status === 'OOB_UPDATE_AVAILABLE' || existing.status === 'SIGNATURE_DRIFT');

        return {
          ...existing,
          installedFirmware: appliance.firmwareVersion,
          cveCount,
          kevCount,
          status: patchedClean ? 'UP_TO_DATE' : existing.status,
          httpStatusCode: patchedClean ? 304 : existing.httpStatusCode,
          httpStatusText: patchedClean ? '304 Not Modified (Patched)' : existing.httpStatusText,
          latestOobFirmware: patchedClean ? appliance.firmwareVersion : existing.latestOobFirmware,
        };
      })
    );
  }, [appliances]);

  const formatUtcTime = () => {
    const now = new Date();
    return `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
  };

  const runScanForTargets = (targetAppliances: RackApplianceRecord[], label: string) => {
    if (isScanning || targetAppliances.length === 0) return;
    clearTimers();

    const targetIds = new Set(targetAppliances.map((a) => a.id));
    setIsScanning(true);
    setScannedCount(0);
    setScanTargetCount(targetAppliances.length);
    setActiveEndpointLabel(`Opening mTLS sessions to centralized manufacturer firmware databases (${targetAppliances.length} assets)...`);
    setShowApiFeed(true);

    setResults((prev) =>
      prev.map((row) =>
        targetIds.has(row.applianceId)
          ? { ...row, status: 'QUEUED', httpStatusCode: null, httpStatusText: 'Queued' }
          : row
      )
    );

    const stepDelay = 260;
    let updatesFound = 0;
    let driftFound = 0;
    let cleanCount = 0;
    let totalLatency = 0;

    targetAppliances.forEach((appliance, idx) => {
      const catalog = resolveManufacturerDbCatalog(appliance);

      const startTimer = window.setTimeout(() => {
        setActiveEndpointLabel(`GET ${catalog.apiEndpoint} · ${appliance.hostname}`);
        setResults((prev) =>
          prev.map((row) =>
            row.applianceId === appliance.id
              ? { ...row, status: 'QUERYING', httpStatusText: 'Querying Vendor API...' }
              : row
          )
        );
      }, idx * stepDelay);

      const finishTimer = window.setTimeout(() => {
        const nowUtc = formatUtcTime();
        const cveCount = appliance.sbomComponents.reduce((sum, c) => sum + c.cves.length, 0);
        const hashDrift =
          appliance.observedFirmwareSha256 !== appliance.expectedFirmwareSha256 ||
          !appliance.tpmPcr0Valid ||
          !appliance.tpmPcr7Valid;

        // Deterministic mock API jitter around vendor base latency
        const jitter = ((idx * 17 + appliance.hostname.length * 7) % 34) - 10;
        const latencyMs = Math.max(28, catalog.baseLatencyMs + jitter);
        totalLatency += latencyMs;

        const reqId = `req_${catalog.vendorKey.slice(0, 4)}_${String(
          (Date.now() + idx * 97) % 999999
        ).padStart(6, '0')}`;

        let nextStatus: BulkScanItemStatus = 'UP_TO_DATE';
        let httpStatusCode = 304;
        let httpStatusText = '304 Not Modified';
        let outcome: 'UPDATE' | 'DRIFT' | 'CLEAN' = 'CLEAN';
        let latestVersion = appliance.firmwareVersion;

        if (hashDrift) {
          nextStatus = 'SIGNATURE_DRIFT';
          httpStatusCode = 200;
          httpStatusText = '200 OK · Digest Drift';
          outcome = 'DRIFT';
          latestVersion = catalog.latestOobFirmware;
          driftFound += 1;
        } else if (cveCount > 0) {
          nextStatus = 'OOB_UPDATE_AVAILABLE';
          httpStatusCode = 200;
          httpStatusText = '200 OK · OOB Patch';
          outcome = 'UPDATE';
          latestVersion = catalog.latestOobFirmware;
          updatesFound += 1;
        } else {
          cleanCount += 1;
        }

        setResults((prev) =>
          prev.map((row) =>
            row.applianceId === appliance.id
              ? {
                  ...row,
                  status: nextStatus,
                  httpStatusCode,
                  httpStatusText,
                  latencyMs,
                  requestId: reqId,
                  latestOobFirmware: latestVersion,
                  checkedAtUtc: nowUtc,
                }
              : row
          )
        );

        setApiLogs((prev) => [
          {
            id: `${reqId}-${idx}`,
            timestampUtc: nowUtc.slice(11, 19),
            method: 'GET',
            endpoint: catalog.apiEndpoint,
            hostname: appliance.hostname,
            httpCode: httpStatusCode,
            statusText: httpStatusText,
            latencyMs,
            outcome,
          },
          ...prev.slice(0, 29),
        ]);

        setScannedCount(idx + 1);

        if (idx === targetAppliances.length - 1) {
          const avgLatency = Math.round(totalLatency / targetAppliances.length);
          setIsScanning(false);
          setActiveEndpointLabel('');
          setLastCompletedAtUtc(nowUtc);
          onRecordBulkScan(
            `BULK OOB INVENTORY SCAN (${targetAppliances.length} Units · ${label})`,
            'Centralized Vendor Firmware APIs (Cisco · Palo Alto · Fortinet · Eviden · Stormshield · Open-Source HSM (Nitrokey NetHSM))',
            `Completed systematic vendor DB query (${avgLatency}ms avg RTT): ${updatesFound} OOB security update(s) available, ${driftFound} firmware signature drift, ${cleanCount} up-to-date (304).`
          );
        }
      }, idx * stepDelay + 190);

      timersRef.current.push(startTimer, finishTimer);
    });
  };

  const handleAbortScan = () => {
    clearTimers();
    setIsScanning(false);
    setActiveEndpointLabel('');
    setResults((prev) =>
      prev.map((row) =>
        row.status === 'QUEUED' || row.status === 'QUERYING'
          ? { ...row, status: 'IDLE', httpStatusText: 'Scan Aborted' }
          : row
      )
    );
  };

  const summary = useMemo(() => {
    const oobUpdates = results.filter((r) => r.status === 'OOB_UPDATE_AVAILABLE').length;
    const drift = results.filter((r) => r.status === 'SIGNATURE_DRIFT').length;
    const upToDate = results.filter((r) => r.status === 'UP_TO_DATE').length;
    const completed = oobUpdates + drift + upToDate;
    const latencies = results
      .map((r) => r.latencyMs)
      .filter((v): v is number => typeof v === 'number');
    const avgLatency =
      latencies.length > 0
        ? Math.round(latencies.reduce((sum, v) => sum + v, 0) / latencies.length)
        : null;
    const uniqueVendorApis = new Set(results.map((r) => r.vendorDbName)).size;

    return { oobUpdates, drift, upToDate, completed, avgLatency, uniqueVendorApis };
  }, [results]);

  const filteredRows = useMemo(() => {
    return results.filter((r) => {
      if (filterMode === 'UPDATES') {
        return r.status === 'OOB_UPDATE_AVAILABLE' || r.status === 'SIGNATURE_DRIFT';
      }
      if (filterMode === 'CLEAN') return r.status === 'UP_TO_DATE';
      return true;
    });
  }, [results, filterMode]);

  const handleExportApiReportJson = () => {
    const payload = {
      reportType: 'AegisCore Bulk Hardware Firmware OOB Inventory Scan',
      generatedAtUtc: formatUtcTime(),
      summary: {
        totalAssets: results.length,
        scannedAssets: summary.completed,
        oobUpdatesAvailable: summary.oobUpdates,
        signatureDrifts: summary.drift,
        upToDate: summary.upToDate,
        avgApiLatencyMs: summary.avgLatency,
        vendorDatabasesQueried: summary.uniqueVendorApis,
      },
      results,
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-bulk-oob-inventory-scan-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);

    setExportToast('Exported Bulk Inventory Scan Mock API Report (JSON)');
    window.setTimeout(() => setExportToast(null), 4000);
  };

  const progressPct =
    scanTargetCount > 0 ? Math.round((scannedCount / scanTargetCount) * 100) : 0;

  const flaggedAppliances = useMemo(() => {
    const flaggedIds = new Set(
      results
        .filter((r) => r.status === 'OOB_UPDATE_AVAILABLE' || r.status === 'SIGNATURE_DRIFT')
        .map((r) => r.applianceId)
    );
    return appliances.filter((a) => flaggedIds.has(a.id));
  }, [results, appliances]);

  return (
    <section
      id="bulk-inventory-scan-section"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header & Action Controls */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <Database className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span className="text-cyan-400 font-semibold uppercase tracking-wider">
              Bulk Inventory Scan
            </span>
            <span aria-hidden="true">·</span>
            <span>Centralized Manufacturer Firmware Databases</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {summary.uniqueVendorApis} Vendor OOB Feeds
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Systematic Out-of-Band (OOB) Security Update Verification
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Query authoritative manufacturer PSIRT/CSAF and Redfish/IPMI firmware catalogs across every rack-mounted security appliance in a single orchestrated pass, with live mock API status codes, latency reporting, and one-click auto-patch staging.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {!isScanning ? (
            <button
              type="button"
              onClick={() => runScanForTargets(appliances, 'Full Fleet')}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              Run Bulk Inventory Scan ({appliances.length})
            </button>
          ) : (
            <button
              type="button"
              onClick={handleAbortScan}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              Abort Scan ({scannedCount}/{scanTargetCount})
            </button>
          )}

          {!isScanning && flaggedAppliances.length > 0 && (
            <button
              type="button"
              onClick={() => runScanForTargets(flaggedAppliances, 'Flagged Re-Check')}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 font-medium text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Re-Scan Flagged ({flaggedAppliances.length})
            </button>
          )}

          <button
            type="button"
            onClick={handleExportApiReportJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium text-xs transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            Export API Report
          </button>
        </div>
      </div>

      {/* Live Progress Bar & Toast */}
      {(isScanning || exportToast) && (
        <div className="pt-3 border-t border-slate-800 space-y-2">
          {isScanning && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 text-cyan-300 font-mono truncate">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin shrink-0" />
                  <span className="truncate">{activeEndpointLabel}</span>
                </div>
                <span className="font-mono tabular-nums text-slate-300 font-semibold shrink-0">
                  {scannedCount} / {scanTargetCount} Queried ({progressPct}%)
                </span>
              </div>
              <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                <div
                  className="h-full bg-cyan-400 transition-all duration-200"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
            </>
          )}
          {exportToast && (
            <div className="flex items-center gap-2 text-xs text-emerald-400 font-medium">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>{exportToast}</span>
            </div>
          )}
        </div>
      )}

      {/* Unboxed Mock API Status Summary Bar + Filter Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pt-2 border-t border-slate-800">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs font-mono tabular-nums">
          <span className="text-slate-300">
            Queried: <strong className="text-slate-100">{summary.completed}/{results.length}</strong>
          </span>
          <span className="text-amber-400 font-semibold">
            OOB Updates: {summary.oobUpdates}
          </span>
          <span className="text-rose-400 font-semibold">
            Signature Drift: {summary.drift}
          </span>
          <span className="text-emerald-400">
            Up-to-Date (304): {summary.upToDate}
          </span>
          <span className="text-cyan-300">
            Avg API RTT: {summary.avgLatency !== null ? `${summary.avgLatency} ms` : '—'}
          </span>
          {lastCompletedAtUtc && (
            <span className="text-slate-400 inline-flex items-center gap-1">
              <Clock className="w-3 h-3" />
              {lastCompletedAtUtc}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px] font-medium">
            {(
              [
                { id: 'ALL', label: `All (${results.length})` },
                {
                  id: 'UPDATES',
                  label: `OOB Flagged (${summary.oobUpdates + summary.drift})`,
                },
                { id: 'CLEAN', label: `Up-to-Date (${summary.upToDate})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterMode(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  filterMode === tab.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setShowApiFeed((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              showApiFeed
                ? 'bg-slate-800 border-slate-700 text-cyan-300'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            API Status Log ({apiLogs.length})
          </button>
        </div>
      </div>

      {/* Systematic Asset-to-Manufacturer DB Results Table */}
      <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/60">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-2.5 px-3 font-semibold">Rack Appliance</th>
              <th className="py-2.5 px-3 font-semibold">Manufacturer DB &amp; OOB Channel</th>
              <th className="py-2.5 px-3 font-semibold">Mock API Status</th>
              <th className="py-2.5 px-3 font-semibold">Installed vs. Latest OOB</th>
              <th className="py-2.5 px-3 font-semibold">Advisory &amp; Digest</th>
              <th className="py-2.5 px-3 font-semibold text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filteredRows.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-400">
                  {summary.completed === 0
                    ? 'Click "Run Bulk Inventory Scan" above to query centralized manufacturer firmware databases.'
                    : 'No rack appliances match the selected filter.'}
                </td>
              </tr>
            ) : (
              filteredRows.map((row) => {
                const matchedAppliance = appliances.find((a) => a.id === row.applianceId);
                const isSelected = row.applianceId === selectedApplianceId;
                return (
                  <tr
                    key={row.applianceId}
                    onClick={() => onSelectAppliance(row.applianceId)}
                    className={`transition-colors cursor-pointer ${
                      isSelected ? 'bg-slate-800/60' : 'hover:bg-slate-900/80'
                    }`}
                  >
                    <td className="py-2.5 px-3 align-top">
                      <div className="flex items-center gap-2">
                        <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        <span className="font-mono font-semibold text-slate-100">
                          {row.hostname}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 pl-5">
                        {row.hardwareModel}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 pl-5">
                        {row.rackLocation}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 align-top">
                      <div className="font-medium text-slate-200">{row.vendorDbName}</div>
                      <div className="text-[10px] font-mono text-slate-400 truncate max-w-[260px]">
                        {row.apiEndpoint}
                      </div>
                      <div className="inline-flex items-center gap-1 text-[10px] font-mono text-cyan-400/90 mt-0.5">
                        <Radio className="w-3 h-3 shrink-0" />
                        <span>{row.oobProtocol}</span>
                      </div>
                    </td>

                    <td className="py-2.5 px-3 align-top font-mono tabular-nums">
                      {row.status === 'QUERYING' ? (
                        <span className="inline-flex items-center gap-1.5 text-cyan-300 font-semibold">
                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                          Querying...
                        </span>
                      ) : row.status === 'QUEUED' ? (
                        <span className="text-slate-400">Queued...</span>
                      ) : row.status === 'OOB_UPDATE_AVAILABLE' ? (
                        <span className="inline-flex items-center gap-1.5 text-amber-400 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          {row.httpStatusText}
                        </span>
                      ) : row.status === 'SIGNATURE_DRIFT' ? (
                        <span className="inline-flex items-center gap-1.5 text-rose-400 font-semibold">
                          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                          {row.httpStatusText}
                        </span>
                      ) : row.status === 'UP_TO_DATE' ? (
                        <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          {row.httpStatusText}
                        </span>
                      ) : (
                        <span className="text-slate-500">{row.httpStatusText}</span>
                      )}

                      {row.latencyMs !== null && (
                        <div className="text-[10px] text-slate-400 mt-0.5">
                          RTT {row.latencyMs} ms · {row.requestId}
                        </div>
                      )}
                    </td>

                    <td className="py-2.5 px-3 align-top font-mono">
                      <div className="text-[11px] text-slate-300">{row.installedFirmware}</div>
                      {(row.status === 'OOB_UPDATE_AVAILABLE' ||
                        row.status === 'SIGNATURE_DRIFT') && (
                        <div className="text-[11px] text-amber-300 font-semibold mt-0.5">
                          → {row.latestOobFirmware}
                        </div>
                      )}
                      {row.status === 'UP_TO_DATE' && (
                        <div className="text-[10px] text-emerald-400/90 mt-0.5">
                          Matches latest signed OOB image
                        </div>
                      )}
                    </td>

                    <td className="py-2.5 px-3 align-top">
                      <div className="font-mono text-[11px] text-slate-200 font-semibold">
                        {row.advisoryId}
                        {row.cveCount > 0 && (
                          <span className="ml-1.5 text-amber-400">
                            ({row.cveCount} CVE{row.cveCount > 1 ? 's' : ''}
                            {row.kevCount > 0 ? ` · ${row.kevCount} KEV` : ''})
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-400 max-w-[230px] truncate">
                        {row.advisoryTitle}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                        SHA-256: {row.signedManifestSha256}
                      </div>
                    </td>

                    <td
                      className="py-2.5 px-3 align-top text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {(row.status === 'OOB_UPDATE_AVAILABLE' ||
                        row.status === 'SIGNATURE_DRIFT') &&
                      matchedAppliance ? (
                        <button
                          type="button"
                          onClick={() => {
                            onSelectAppliance(matchedAppliance.id);
                            onTriggerAutoPatch(matchedAppliance);
                          }}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-[11px] font-semibold transition-colors cursor-pointer whitespace-nowrap"
                        >
                          <DownloadCloud className="w-3.5 h-3.5" />
                          Stage Auto-Patch
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onSelectAppliance(row.applianceId)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap"
                        >
                          Inspect
                          <ExternalLink className="w-3 h-3" />
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Live Mock API Status Reporting Stream */}
      {showApiFeed && (
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-mono font-semibold text-slate-300 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              Manufacturer Firmware DB Mock API Status Stream
            </span>
            <span className="font-mono text-slate-500">
              mTLS 1.3 · CSAF 2.0 / Redfish OOB Responses
            </span>
          </div>
          {apiLogs.length === 0 ? (
            <div className="text-[11px] font-mono text-slate-500 py-2">
              [IDLE] Trigger &quot;Run Bulk Inventory Scan&quot; to inspect live HTTP response codes, endpoint URIs, and OOB advisory verdicts.
            </div>
          ) : (
            <div className="max-h-[140px] overflow-y-auto space-y-1 font-mono text-[11px] tabular-nums pr-1">
              {apiLogs.map((log) => (
                <div
                  key={log.id}
                  className="flex flex-wrap items-center justify-between gap-2 py-0.5 border-b border-slate-900 last:border-b-0"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-slate-500 shrink-0">{log.timestampUtc}</span>
                    <span className="text-cyan-400 font-semibold shrink-0">{log.method}</span>
                    <span className="text-slate-300 truncate">{log.endpoint}</span>
                    <span className="text-slate-500 shrink-0">({log.hostname})</span>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span
                      className={`font-semibold ${
                        log.outcome === 'DRIFT'
                          ? 'text-rose-400'
                          : log.outcome === 'UPDATE'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {log.statusText}
                    </span>
                    <span className="text-slate-400 w-14 text-right">{log.latencyMs} ms</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
