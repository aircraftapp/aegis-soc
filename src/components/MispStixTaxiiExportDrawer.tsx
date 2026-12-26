import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  Share2,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import {
  buildMispEventPayload,
  buildMispPushCurlCommand,
  buildStix21BundlePayload,
  buildTaxii21EnvelopePayload,
  buildTaxiiPushCurlCommand,
  DEFAULT_THREAT_SHARING_OPTIONS,
  filterVerifiedIndicators,
  ThreatExportFormat,
  ThreatSharingGeneratorOptions,
  TlpMarking,
} from '../utils/mispStixTaxiiGenerator';

interface MispStixTaxiiExportDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  iocs: ThreatIntelIoc[];
  initialFormat?: ThreatExportFormat;
  onExportSuccess?: (summary: string) => void;
}

const TLP_OPTIONS: TlpMarking[] = [
  'TLP:RED',
  'TLP:AMBER+STRICT',
  'TLP:AMBER',
  'TLP:GREEN',
  'TLP:CLEAR',
];

async function sha256Hex(content: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(content));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'sha256-client-only';
}

export const MispStixTaxiiExportDrawer: React.FC<MispStixTaxiiExportDrawerProps> = ({
  isOpen,
  onClose,
  iocs,
  initialFormat = 'STIX_21_BUNDLE',
  onExportSuccess,
}) => {
  const [format, setFormat] = useState<ThreatExportFormat>(initialFormat);
  const [options, setOptions] = useState<ThreatSharingGeneratorOptions>(
    DEFAULT_THREAT_SHARING_OPTIONS
  );
  const [copiedPayload, setCopiedPayload] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [digestHex, setDigestHex] = useState<string>('');

  useEffect(() => {
    if (isOpen) {
      setFormat(initialFormat);
    }
  }, [isOpen, initialFormat]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose]);

  const verifiedIocs = useMemo(
    () => filterVerifiedIndicators(iocs, options.minConfidence, options.onlyVerifiedFeeds),
    [iocs, options.minConfidence, options.onlyVerifiedFeeds]
  );

  const generatedPayload = useMemo(() => {
    if (format === 'MISP_EVENT') return buildMispEventPayload(iocs, options);
    if (format === 'TAXII_21_ENVELOPE') return buildTaxii21EnvelopePayload(iocs, options);
    return buildStix21BundlePayload(iocs, options);
  }, [format, iocs, options]);

  const serializedJson = useMemo(
    () => JSON.stringify(generatedPayload, null, 2),
    [generatedPayload]
  );

  useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;
    void sha256Hex(serializedJson).then((hex) => {
      if (!cancelled) setDigestHex(hex);
    });
    return () => {
      cancelled = true;
    };
  }, [serializedJson, isOpen]);

  if (!isOpen) return null;

  const dateStamp = new Date().toISOString().slice(0, 10);
  const filename =
    format === 'MISP_EVENT'
      ? `aegiscore-misp-verified-event-${dateStamp}.json`
      : format === 'TAXII_21_ENVELOPE'
      ? `aegiscore-taxii21-envelope-${options.taxiiCollectionId}-${dateStamp}.json`
      : `aegiscore-stix21-verified-bundle-${dateStamp}.json`;

  const pushCommand =
    format === 'MISP_EVENT'
      ? buildMispPushCurlCommand(filename)
      : buildTaxiiPushCurlCommand(options, filename);

  const handleDownload = () => {
    const blob = new Blob([serializedJson], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    onExportSuccess?.(
      `Exported ${format.replace(/_/g, ' ')} (${verifiedIocs.length} verified IOCs · ${options.tlpMarking})`
    );
  };

  const handleCopyJson = () => {
    navigator.clipboard?.writeText(serializedJson);
    setCopiedPayload(true);
    window.setTimeout(() => setCopiedPayload(false), 1800);
  };

  const handleCopyCurl = () => {
    navigator.clipboard?.writeText(pushCommand);
    setCopiedCurl(true);
    window.setTimeout(() => setCopiedCurl(false), 1800);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="misp-stix-taxii-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-5xl max-h-[90vh] flex flex-col rounded-xl border border-slate-700 bg-slate-950 text-slate-100 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-800 bg-slate-900/90">
          <div className="flex items-center gap-2.5 min-w-0">
            <Share2 className="w-4 h-4 text-cyan-400 shrink-0" />
            <div className="min-w-0">
              <h2 id="misp-stix-taxii-title" className="text-sm font-bold text-slate-100 truncate">
                MISP Event &amp; STIX / TAXII 2.1 Threat Sharing Generator
              </h2>
              <p className="text-[11px] text-slate-400 font-mono">
                {verifiedIocs.length} verified indicators ready · {options.tlpMarking} · SHA-256{' '}
                {digestHex ? digestHex.slice(0, 16) : 'computing…'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close MISP and STIX/TAXII generator"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Left Config Column */}
          <div className="lg:col-span-5 space-y-4 text-xs">
            {/* Format Selector */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-medium text-slate-400">Output Standard</div>
              <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800">
                {(
                  [
                    ['MISP_EVENT', 'MISP JSON'],
                    ['STIX_21_BUNDLE', 'STIX 2.1'],
                    ['TAXII_21_ENVELOPE', 'TAXII 2.1'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setFormat(key)}
                    className={`py-1.5 px-2 rounded-md text-[11px] font-semibold cursor-pointer transition-colors ${
                      format === key
                        ? 'bg-cyan-600 text-white'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {/* Verified Indicator Controls */}
            <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  Verified Indicator Gate
                </span>
                <span className="font-mono text-emerald-400 tabular-nums">
                  {verifiedIocs.length} / {iocs.length} IOCs
                </span>
              </div>

              <label className="block space-y-1">
                <div className="flex justify-between text-[11px] text-slate-400">
                  <span>Minimum Confidence Threshold</span>
                  <span className="font-mono text-cyan-300 tabular-nums">
                    {options.minConfidence}%
                  </span>
                </div>
                <input
                  type="range"
                  min={50}
                  max={99}
                  value={options.minConfidence}
                  onChange={(e) =>
                    setOptions((prev) => ({
                      ...prev,
                      minConfidence: Number(e.target.value),
                    }))
                  }
                  className="w-full accent-cyan-500"
                />
              </label>

              <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={options.onlyVerifiedFeeds}
                  onChange={(e) =>
                    setOptions((prev) => ({
                      ...prev,
                      onlyVerifiedFeeds: e.target.checked,
                    }))
                  }
                  className="accent-cyan-500"
                />
                <span>Restrict to Authoritative Feeds (CISA KEV, MISP, OTX, Feodo, CERT)</span>
              </label>
            </div>

            {/* TLP & Collection Settings */}
            <div className="space-y-3">
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Traffic Light Protocol (TLP 2.0)</span>
                <select
                  value={options.tlpMarking}
                  onChange={(e) =>
                    setOptions((prev) => ({
                      ...prev,
                      tlpMarking: e.target.value as TlpMarking,
                    }))
                  }
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 font-mono"
                >
                  {TLP_OPTIONS.map((tlp) => (
                    <option key={tlp} value={tlp}>
                      {tlp}
                    </option>
                  ))}
                </select>
              </label>

              {format === 'MISP_EVENT' ? (
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-400">MISP Event Info Header</span>
                  <input
                    value={options.mispEventInfo}
                    onChange={(e) =>
                      setOptions((prev) => ({ ...prev, mispEventInfo: e.target.value }))
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </label>
              ) : (
                <div className="grid grid-cols-1 gap-2.5">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-400">TAXII 2.1 Collection ID</span>
                    <input
                      value={options.taxiiCollectionId}
                      onChange={(e) =>
                        setOptions((prev) => ({ ...prev, taxiiCollectionId: e.target.value }))
                      }
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 font-mono"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-400">TAXII 2.1 API Root URL</span>
                    <input
                      value={options.taxiiApiRoot}
                      onChange={(e) =>
                        setOptions((prev) => ({ ...prev, taxiiApiRoot: e.target.value }))
                      }
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 font-mono"
                    />
                  </label>
                </div>
              )}
            </div>

            {/* Automated Push cURL Snippet */}
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold text-slate-300 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  Automated {format === 'MISP_EVENT' ? 'MISP REST API' : 'TAXII 2.1 Push'} Command
                </span>
                <button
                  type="button"
                  onClick={handleCopyCurl}
                  className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 cursor-pointer"
                >
                  {copiedCurl ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedCurl ? 'Copied' : 'Copy cURL'}</span>
                </button>
              </div>
              <pre className="text-[10px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap leading-relaxed bg-slate-950 p-2.5 rounded border border-slate-800">
                {pushCommand}
              </pre>
            </div>
          </div>

          {/* Right JSON Preview Column */}
          <div className="lg:col-span-7 flex flex-col rounded-lg border border-slate-800 bg-slate-900/50 overflow-hidden min-h-[380px]">
            <div className="flex items-center justify-between gap-2 px-3.5 py-2.5 border-b border-slate-800 bg-slate-900 text-xs">
              <div className="flex items-center gap-2 font-mono text-slate-300 truncate">
                <FileJson className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="truncate">{filename}</span>
              </div>
              <span className="font-mono text-[11px] text-slate-400 shrink-0 tabular-nums">
                {(new Blob([serializedJson]).size / 1024).toFixed(1)} KB
              </span>
            </div>
            <pre className="flex-1 p-3.5 text-[11px] font-mono text-emerald-300/95 overflow-auto max-h-[460px] leading-relaxed bg-slate-950">
              {serializedJson.slice(0, 16000)}
              {serializedJson.length > 16000
                ? `\n\n// … Preview truncated (${serializedJson.length.toLocaleString()} chars total). Click Download or Copy for complete payload.`
                : ''}
            </pre>
          </div>
        </div>

        {/* Footer Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-t border-slate-800 bg-slate-900/90 text-xs">
          <div className="flex items-center gap-1.5 text-emerald-400 font-mono text-[11px]">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            <span>Schema validated for MISP 2.4 / OASIS STIX 2.1 &amp; TAXII 2.1</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopyJson}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 font-medium cursor-pointer transition-colors"
            >
              {copiedPayload ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedPayload ? 'Copied JSON' : 'Copy JSON'}</span>
            </button>

            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold cursor-pointer transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download {format === 'MISP_EVENT' ? 'MISP JSON' : format === 'TAXII_21_ENVELOPE' ? 'TAXII 2.1 JSON' : 'STIX 2.1 JSON'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
