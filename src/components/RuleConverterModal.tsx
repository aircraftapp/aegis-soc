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

              {/* Sovereign EU: Stormshield SNS (ANSSI Qualification Standard) */}
              {(() => {
                const snsRule = `# Stormshield SNS 4.8 LTSB (ANSSI Qualification Standard / SMC CLI)\nCONFIG OBJECT HOST NEW name="Aegis_Quarantine_${sourceIp.replace(/[^0-9a-zA-Z]/g, '_')}" ip="${sourceIp}"\nCONFIG FILTER RULE INSERT index=10 state=on action=block log=all srctarget="Aegis_Quarantine_${sourceIp.replace(/[^0-9a-zA-Z]/g, '_')}" dstport="${port}" proto="${protocol}" comment="AegisCore SOAR"\nCONFIG FILTER ACTIVATE`;
                return (
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-emerald-400">
                        Sovereign EU: Stormshield SNS (ANSSI Qualification Standard · SMC CLI)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(snsRule, 'sns')}
                        className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                      >
                        {copiedKey === 'sns' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        Copy SNS CLI
                      </button>
                    </div>
                    <pre className="text-xs font-mono text-emerald-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                      {snsRule}
                    </pre>
                    <p className="text-[11px] text-slate-400">
                      Inserts a top-priority logged block object into Stormshield Network Security with immediate SMC policy activation for LPM/OIV and NIS2 compliance.
                    </p>
                  </div>
                );
              })()}

              {/* Sovereign Open-Source BSD: OPNsense REST Alias + PF */}
              {(() => {
                const opnRule = `# OPNsense 25.1 Business REST API + PF Dynamic Alias\ncurl -X POST -u "$OPN_KEY:$OPN_SECRET" -H "Content-Type: application/json" \\\n  -d '{"address":"${sourceIp}"}' \\\n  https://opnsense.eu.local/api/firewall/alias_util/add/AegisCore_Blocklist_API\n# PF rule: block in quick log proto ${protocol} from <AegisCore_Blocklist_API> to any port ${port}`;
                return (
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-cyan-400">
                        Open-Source BSD: OPNsense REST Alias &amp; PF Hook
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(opnRule, 'opn')}
                        className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                      >
                        {copiedKey === 'opn' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        Copy OPNsense
                      </button>
                    </div>
                    <pre className="text-xs font-mono text-cyan-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                      {opnRule}
                    </pre>
                    <p className="text-[11px] text-slate-400">
                      Appends the offending CIDR directly into the live OPNsense PF table via authenticated REST without reloading the full ruleset.
                    </p>
                  </div>
                );
              })()}

              {/* Enterprise: Check Point Quantum SAM + Management API */}
              {(() => {
                const cpRule = `# Check Point Quantum Gaia R81.20 — Immediate SAM Enforcement\nfw sam -s localhost -t 3600 -i src ${sourceIp} -J drop -l\nmgmt_cli add access-rule layer "Network" position top name "AegisCore-Block-${port}" \\\n  source "${sourceIp}" destination "Any" service "${protocol.toUpperCase()}_${port}" action "Drop" track "Log"`;
                return (
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-cyan-400">
                        Enterprise: Check Point Quantum (fw sam &amp; Management API)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(cpRule, 'cp')}
                        className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                      >
                        {copiedKey === 'cp' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        Copy Check Point
                      </button>
                    </div>
                    <pre className="text-xs font-mono text-cyan-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                      {cpRule}
                    </pre>
                    <p className="text-[11px] text-slate-400">
                      Applies immediate sub-second Suspicious Activity Monitoring (SAM) drops while staging a permanent logged Management API rule.
                    </p>
                  </div>
                );
              })()}

              {/* Cloud-Native eBPF: Cilium / Tetragon Kubernetes Policy */}
              {(() => {
                const ciliumRule = `apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata:\n  name: aegis-soar-deny-${port}\nspec:\n  endpointSelector:\n    matchLabels: { enclave: secnumcloud-prod }\n  ingressDeny:\n    - fromCIDR: ["${sourceIp.includes('/') ? sourceIp : `${sourceIp}/32`}"]\n      toPorts:\n        - ports: [{ port: "${port}", protocol: "${protocol.toUpperCase()}" }]`;
                return (
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-emerald-400">
                        Cloud-Native eBPF: Cilium / Tetragon (CiliumClusterwideNetworkPolicy)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(ciliumRule, 'cilium')}
                        className="text-slate-400 hover:text-slate-200 flex items-center gap-1 text-[11px]"
                      >
                        {copiedKey === 'cilium' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        Copy Cilium YAML
                      </button>
                    </div>
                    <pre className="text-xs font-mono text-emerald-300 overflow-x-auto bg-slate-900 p-2.5 rounded">
                      {ciliumRule}
                    </pre>
                    <p className="text-[11px] text-slate-400">
                      Enforces kernel-level L3/L4/L7 eBPF drops across sovereign Kubernetes pods on 3DS OUTSCALE OKS and Scaleway Kapsule.
                    </p>
                  </div>
                );
              })()}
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
