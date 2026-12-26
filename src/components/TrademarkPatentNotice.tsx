import React, { useEffect, useState } from 'react';
import { Award, Scale, ShieldCheck, X } from 'lucide-react';
import { INITIAL_USPTO_PATENT_DOCKETS } from '../data/usptoIpData';
import { getStandardsSummaryCounts } from '../data/standardsComplianceMatrix';
import { RfcIeeeIsoStandardsMatrixPanel } from './RfcIeeeIsoStandardsMatrixPanel';

const PATENT_MARKING_ENTRIES = INITIAL_USPTO_PATENT_DOCKETS.map((d) => ({
  docketId: d.docketId,
  applicationNumber: d.applicationNumber,
  title: d.title,
  jurisdiction: d.jurisdiction,
  status:
    d.stage === 'NOTICE_OF_ALLOWANCE'
      ? 'Notice of Allowance'
      : d.stage === 'ISSUED_PATENT'
      ? 'Issued Patent'
      : 'Patent Pending',
  scope: d.shortScope,
}));

export const TrademarkPatentModal: React.FC<{
  isOpen: boolean;
  onClose: () => void;
  onOpenUsptoIpCenter?: () => void;
}> = ({ isOpen, onClose, onOpenUsptoIpCenter }) => {
  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="aegiscore-legal-ip-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-4xl max-h-[88vh] overflow-y-auto rounded-2xl border border-slate-700 bg-[#070d19] text-slate-100 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sticky top-0 z-10 flex items-center justify-between gap-3 px-6 py-4 border-b border-slate-800 bg-[#070d19]/95 backdrop-blur-md">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-cyan-950/80 border border-cyan-500/40 text-cyan-300">
              <Scale className="w-4 h-4" />
            </div>
            <div>
              <h2 id="aegiscore-legal-ip-title" className="text-base font-bold text-white">
                Trademarks, Patents, Open-Source IP &amp; RFC / IEEE / ISO Legal Notices
              </h2>
              <p className="text-[11px] font-mono text-slate-400">
                AegisCore® Systems · Virtual Patent Marking (35 U.S.C. § 287(a) &amp; EPC Art. 67) · Normative Standards Schedule
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close trademarks and patents notice"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-6 text-xs leading-relaxed">
          {/* Section 1: Trademarks */}
          <section className="space-y-2.5">
            <div className="flex items-center gap-2 text-sm font-bold text-cyan-200">
              <Award className="w-4 h-4 text-cyan-400" />
              <h3>1. Trademarks &amp; Brand Attribution</h3>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/85 p-4 space-y-2 text-slate-300">
              <p>
                <strong className="text-white">AegisCore®</strong>,{' '}
                <strong className="text-white">AegisCore XDR™</strong>, and{' '}
                <strong className="text-white">AegisCore Sovereign Cyber Defense Command™</strong>{' '}
                are registered trademarks or trademarks of AegisCore Systems in the European Union,
                the United States, and other jurisdictions. Unauthorized commercial use of these
                marks is strictly prohibited.
              </p>
              <p className="text-slate-400">
                <strong className="text-slate-200">Third-Party Trademarks Disclaimer:</strong>{' '}
                WireGuard® is a registered trademark of Jason A. Donenfeld. OpenVPN® is a
                registered trademark of OpenVPN Inc. Linux® is the registered trademark of Linus
                Torvalds in the U.S. and other countries. FreeBSD® is a registered trademark of the
                FreeBSD Foundation. OpenBSD™ is a trademark of the OpenBSD Project. OpenSSL™ is a
                trademark of the OpenSSL Software Foundation. OpenStack® and Kubernetes® are
                registered trademarks of the Linux Foundation / CNCF. Nitrokey® is a registered
                trademark of Nitrokey GmbH. Zeek®, CrowdSec™, OpenSearch®, Cilium®, Falco™,
                OpenZiti™, MITRE ATT&amp;CK®, and NIST® are trademarks or registered trademarks of
                their respective owners. All third-party product names, open-source project names,
                and standards references are used solely for technical interoperability and
                identification and do not imply sponsorship, commercial partnership, or endorsement.
              </p>
            </div>
          </section>

          {/* Section 2: Virtual Patent Marking */}
          <section className="space-y-2.5">
            <div className="flex items-center gap-2 text-sm font-bold text-amber-200">
              <ShieldCheck className="w-4 h-4 text-amber-400" />
              <h3>2. Virtual Patent Marking &amp; Patent-Pending Portfolio</h3>
            </div>
            <p className="text-slate-300">
              This notice serves as virtual patent marking under 35 U.S.C. § 287(a) and European
              Patent Convention (EPC) Article 67 for technologies embodied in the AegisCore® XDR &amp;
              Unified Firewall Command Center. Additional international patent applications may be
              pending.
            </p>
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/85">
              <table className="w-full text-left border-collapse text-[11px] font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px]">
                    <th className="py-2.5 px-3">Docket ID</th>
                    <th className="py-2.5 px-3">Invention &amp; Scope</th>
                    <th className="py-2.5 px-3">Jurisdiction</th>
                    <th className="py-2.5 px-3 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {PATENT_MARKING_ENTRIES.map((pat) => (
                    <tr key={pat.docketId} className="hover:bg-slate-900/60">
                      <td className="py-2.5 px-3 font-bold text-cyan-300 whitespace-nowrap align-top">
                        {pat.docketId}
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <div className="font-sans font-semibold text-slate-100">{pat.title}</div>
                        <div className="font-sans text-[11px] text-slate-400 mt-0.5">
                          {pat.scope}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap align-top">
                        {pat.jurisdiction}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap align-top">
                        <span className="inline-flex items-center px-2 py-0.5 rounded bg-amber-950/80 border border-amber-500/60 text-amber-200 text-[10px] font-bold">
                          {pat.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Section 3: Open-Source Patent Grants */}
          <section className="rounded-xl border border-emerald-500/35 bg-emerald-950/25 p-4 space-y-1.5">
            <div className="font-bold text-emerald-200 text-xs">
              3. Open-Source Patent Grants &amp; Permissive Attribution
            </div>
            <p className="text-slate-300">
              Integrated permissive open-source components licensed under{' '}
              <strong className="text-white">Apache-2.0</strong> (including OpenSSL 3.x, Nitrokey
              NetHSM, OpenSearch, Cilium Tetragon, Falco, OpenCTI, OpenZiti, Zitadel, Trivy, Syft,
              and Grype) include express contributor patent grants and defensive patent-termination
              provisions under Section 3 of the Apache License 2.0. BSD-2-Clause, BSD-3-Clause,
              ISC, and MIT components retain their respective copyright notices and disclaimers as
              documented in the Permissive OSS &amp; SBOM Catalog.
            </p>
          </section>

          {/* Section 4: Normative IETF RFC, IEEE & ISO/IEC Standards Legal Mapping */}
          <section className="space-y-3">
            <div className="rounded-xl border border-slate-800 bg-slate-950/85 p-4 space-y-2 text-slate-300">
              <div className="font-bold text-cyan-200 text-xs">
                4. Normative IETF RFC, IEEE &amp; ISO/IEC Technical Standards Attribution &amp; Legal Scope
              </div>
              <p>
                AegisCore® maps{' '}
                <strong className="text-white tabular-nums">
                  {getStandardsSummaryCounts().total} normative standards
                </strong>{' '}
                ({getStandardsSummaryCounts().rfc} IETF RFCs, {getStandardsSummaryCounts().ieee} IEEE
                standards, and {getStandardsSummaryCounts().iso} ISO/IEC standards) across routing
                security (RFC 4271/6811/8481/8205/9234), link &amp; timing security (IEEE
                802.1AE/802.1X/1588/1686), cryptographic modules (ISO/IEC 19790 / FIPS 140-3, CC
                EAL4+ ISO/IEC 15408), judicial evidence custody (ISO/IEC 27037, RFC 3161, RFC 8032),
                and privacy/continuity governance (ISO/IEC 27001/27002/27017/27018/27701/22301/62443).
              </p>
              <p className="text-slate-400">
                <strong className="text-slate-200">Standards Bodies Non-Endorsement Notice:</strong>{' '}
                IETF® and RFC designations are published by the IETF Trust. IEEE® is a registered
                trademark of the Institute of Electrical and Electronics Engineers, Inc. ISO® and
                IEC® are registered trademarks of the International Organization for Standardization
                and the International Electrotechnical Commission. Technical alignment with these
                specifications does not constitute official certification or endorsement by IETF,
                IEEE, ISO, or IEC; customer organizational certification remains governed by Section
                9 of the Commercial Purchase Terms.
              </p>
            </div>

            <RfcIeeeIsoStandardsMatrixPanel
              compact
              title="Mapped IETF RFC, IEEE & ISO/IEC Requirements"
              subtitle="Filterable legal schedule binding platform security controls to published IETF RFC, IEEE, and ISO/IEC specifications."
            />
          </section>
        </div>

        <div className="px-6 py-3.5 border-t border-slate-800 bg-slate-950/90 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
          <span>© 2026 AegisCore® Systems. All Rights Reserved.</span>
          <div className="flex items-center gap-2">
            {onOpenUsptoIpCenter && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenUsptoIpCenter();
                }}
                className="px-3 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/60 text-emerald-200 font-semibold cursor-pointer transition-colors"
              >
                Open USPTO IP Command Center
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/60 text-cyan-200 font-semibold cursor-pointer transition-colors"
            >
              Close Notice
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export const TrademarkPatentFooterBar: React.FC<{
  compact?: boolean;
  onOpenUsptoIpCenter?: () => void;
}> = ({ compact = false, onOpenUsptoIpCenter }) => {
  const [isLegalOpen, setIsLegalOpen] = useState(false);

  return (
    <>
      <footer
        aria-label="Trademarks, Patents and Legal Notices"
        className={`border-t border-slate-800/85 bg-[#050914] text-slate-400 ${
          compact ? 'px-4 sm:px-6 py-3' : 'px-6 py-4'
        }`}
      >
        <div className="max-w-[1600px] mx-auto flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-[11px] font-mono">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="text-slate-200 font-semibold">
              © 2026 AegisCore® Systems · AegisCore XDR™
            </span>
            <span className="text-slate-600 hidden sm:inline">|</span>
            <span className="text-amber-300/95">
              Patents Pending (35 U.S.C. § 287(a) · EPC Art. 67)
            </span>
            <span className="text-slate-600 hidden md:inline">|</span>
            <span className="text-slate-400 hidden md:inline">
              RFC · IEEE · ISO/IEC Legal Conformance Matrix · Apache-2.0 / BSD / MIT OSS Notices
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {onOpenUsptoIpCenter && (
              <button
                type="button"
                onClick={onOpenUsptoIpCenter}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-700 hover:border-emerald-500/70 bg-slate-900/90 hover:bg-slate-800 text-emerald-300 hover:text-emerald-200 font-semibold transition-colors cursor-pointer whitespace-nowrap"
              >
                <Award className="w-3 h-3" />
                <span>USPTO IP Office</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setIsLegalOpen(true)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-700 hover:border-cyan-500/70 bg-slate-900/90 hover:bg-slate-800 text-cyan-300 hover:text-cyan-200 font-semibold transition-colors cursor-pointer whitespace-nowrap"
            >
              <Scale className="w-3 h-3" />
              <span>Legal, IP &amp; Standards</span>
            </button>
          </div>
        </div>
      </footer>

      <TrademarkPatentModal
        isOpen={isLegalOpen}
        onClose={() => setIsLegalOpen(false)}
        onOpenUsptoIpCenter={onOpenUsptoIpCenter}
      />
    </>
  );
};
