import React, { useState } from 'react';
import { Terminal, Copy, Check, X, Sparkles, Shield, ArrowRight } from 'lucide-react';

interface RuleConverterModalProps {
  isOpen: boolean;
  onClose: () => void;
  onConvertRule: (intent: string, srcIp?: string, port?: string, proto?: string) => Promise<any>;
}

export const RuleConverterModal: React.FC<RuleConverterModalProps> = ({
  isOpen,
  onClose,
  onConvertRule,
}) => {
  const [intent, setIntent] = useState(
    'Rate limit inbound HTTPS to 100 conns/sec, drop abusers into dynamic quarantine table and log via BPF'
  );
  const [sourceIp, setSourceIp] = useState('198.51.100.0/24');
  const [port, setPort] = useState('443');
  const [protocol, setProtocol] = useState('tcp');
  const [loading, setLoading] = useState(false);
  const [conversionResult, setConversionResult] = useState<any>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleConvert = async () => {
    setLoading(true);
    try {
      const res = await onConvertRule(intent, sourceIp, port, protocol);
      setConversionResult(res);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-4xl max-h-[90vh] flex flex-col overflow-hidden shadow-2xl">
        {/* Modal Header */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400 flex items-center justify-center">
              <Terminal className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-100">AI Multi-OS Firewall Rule Synthesizer</h2>
              <p className="text-xs text-slate-400">
                Compile human security intent into synchronized OpenBSD PF, FreeBSD IPFW, Linux nftables, and Palo Alto rules
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 transition-colors p-1"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-5 flex-1">
          {/* Intent Input */}
          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300">
              Security Policy Intent (Natural Language or Security Requirement):
            </label>
            <textarea
              rows={2}
              value={intent}
              onChange={(e) => setIntent(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/60 font-sans"
              placeholder="e.g. Rate limit inbound SSH on OpenBSD to 10 connections per minute and dump abusers into table <bruteforce>..."
            />
          </div>

          {/* Parameters row */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="text-[11px] font-medium text-slate-400 block mb-1">Source CIDR / IP</label>
              <input
                type="text"
                value={sourceIp}
                onChange={(e) => setSourceIp(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/60"
              />
            </div>
            <div>
              <label className="text-[11px] font-medium text-slate-400 block mb-1">Destination Port</label>
              <input
                type="text"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/60"
              />
            </div>
            <div>
              <label className="text-[11px] font-medium text-slate-400 block mb-1">Protocol</label>
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/60"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
                <option value="any">ANY</option>
              </select>
            </div>
          </div>

          <div className="flex justify-end pt-1">
            <button
              type="button"
              onClick={handleConvert}
              disabled={loading}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors flex items-center gap-1.5 disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {loading ? 'Synthesizing Rules...' : 'Synthesize Multi-OS Rulebase'}
            </button>
          </div>

          {/* Results Display */}
          {conversionResult && (
            <div className="space-y-4 pt-3 border-t border-slate-800">
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider">
                Synthesized Multi-OS Rule Outputs:
              </h3>

              {/* OpenBSD PF */}
              {conversionResult.openbsdPf && (
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-cyan-400">OpenBSD Packet Filter (pf.conf)</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(conversionResult.openbsdPf.syntax, 'obsd')}
                      className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                    >
                      {copiedKey === 'obsd' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      Copy PF Rule
                    </button>
                  </div>
                  <pre className="text-xs font-mono text-cyan-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                    {conversionResult.openbsdPf.syntax}
                  </pre>
                  <p className="text-[11px] text-slate-400">{conversionResult.openbsdPf.explanation}</p>
                </div>
              )}

              {/* FreeBSD IPFW */}
              {conversionResult.freebsdIpfw && (
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-cyan-400">FreeBSD IPFW & Dummynet</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(conversionResult.freebsdIpfw.syntax, 'fbsd')}
                      className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                    >
                      {copiedKey === 'fbsd' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      Copy IPFW
                    </button>
                  </div>
                  <pre className="text-xs font-mono text-cyan-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                    {conversionResult.freebsdIpfw.syntax}
                  </pre>
                  <p className="text-[11px] text-slate-400">{conversionResult.freebsdIpfw.explanation}</p>
                </div>
              )}

              {/* Linux nftables */}
              {conversionResult.linuxNftables && (
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-cyan-400">Linux nftables (inet table)</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(conversionResult.linuxNftables.syntax, 'nft')}
                      className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                    >
                      {copiedKey === 'nft' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      Copy nftables
                    </button>
                  </div>
                  <pre className="text-xs font-mono text-cyan-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                    {conversionResult.linuxNftables.syntax}
                  </pre>
                  <p className="text-[11px] text-slate-400">{conversionResult.linuxNftables.explanation}</p>
                </div>
              )}

              {/* Commercial Palo Alto PAN-OS */}
              {conversionResult.commercialPaloAlto && (
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-cyan-400">Commercial: Palo Alto PAN-OS CLI / XML</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(conversionResult.commercialPaloAlto.cliSyntax, 'pan')}
                      className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                    >
                      {copiedKey === 'pan' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      Copy PAN-OS CLI
                    </button>
                  </div>
                  <pre className="text-xs font-mono text-cyan-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                    {conversionResult.commercialPaloAlto.cliSyntax}
                  </pre>
                  <p className="text-[11px] text-slate-400">{conversionResult.commercialPaloAlto.explanation}</p>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-3 bg-slate-950 border-t border-slate-800 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors"
          >
            Close Synthesizer
          </button>
        </div>
      </div>
    </div>
  );
};
