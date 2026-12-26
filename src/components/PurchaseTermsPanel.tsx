import React, { useState } from 'react';
import {
  Scale,
  FileText,
  Download,
  Copy,
  Check,
  ShieldCheck,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { RfcIeeeIsoStandardsMatrixPanel } from './RfcIeeeIsoStandardsMatrixPanel';

interface PurchaseTermsPanelProps {
  accepted?: boolean;
  onAcceptanceChange?: (accepted: boolean) => void;
}

const FULL_TERMS_MARKDOWN = `# AEGISCORE XDR / QUANTUMGATE — COMMERCIAL TERMS AND CONDITIONS OF PURCHASE
Effective Date: 2026-12-26 | Document Version: v3.1-EU-SOVEREIGN

> IMPORTANT LEGAL NOTICE: This document is a commercial enterprise software and security appliance purchase template designed to allocate operational risk and limit vendor liability to the maximum extent permitted by applicable law. Before commercial execution, both parties should have qualified legal counsel review and adapt these terms to the specific governing jurisdiction and mandatory statutory rules (including EU, French, UK, or US commercial codes).

## 1. SCOPE OF AGREEMENT & LICENSE GRANT
1.1 Subject to timely payment of all applicable fees set forth on the Order Form, Vendor grants Customer a non-exclusive, non-transferable, non-sublicensable, time-limited license to deploy and operate the AegisCore XDR / QuantumGate software, telemetry collectors, and documentation ("Platform") strictly within Customer's authorized infrastructure and licensed node count.
1.2 All intellectual property rights, source code, cryptographic orchestration modules, detection rules, and UI assets remain the sole property of Vendor and its licensors. Open-source components (e.g., OpenBSD, FreeBSD, Linux netfilter, Suricata, Zeek, OpenSSL, Keycloak, OpenBao) remain governed by their respective open-source licenses and are provided without additional warranty from Vendor.

## 2. DISCLAIMER OF WARRANTIES ("AS IS" / NO GUARANTEE OF BREACH IMMUNITY)
2.1 THE PLATFORM, THREAT INTELLIGENCE FEEDS, POST-QUANTUM CRYPTOGRAPHIC WRAPPERS, AI-ASSISTED BRIEFINGS, AND SIMULATION CONSOLES ARE PROVIDED "AS IS" AND "AS AVAILABLE" WITHOUT WARRANTY OF ANY KIND, EXPRESS, IMPLIED, OR STATUTORY, INCLUDING IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, OR UNINTERRUPTED OPERATION.
2.2 CYBERSECURITY RISK ACKNOWLEDGMENT: Customer expressly acknowledges that no cybersecurity software, firewall, EDR, post-quantum cryptography module, or threat intelligence feed can guarantee 100% prevention, detection, or elimination of cyberattacks, zero-day exploits, nation-state intrusions, RF/GNSS spoofing, insider threats, or ransomware. Vendor does not warrant that the Platform will render Customer immune from security incidents or regulatory enforcement.

## 3. LIMITATION OF LIABILITY & EXCLUSION OF CONSEQUENTIAL DAMAGES
3.1 EXCLUSION OF INDIRECT DAMAGES: TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, IN NO EVENT SHALL VENDOR, ITS FOUNDERS, DIRECTORS, EMPLOYEES, AFFILIATES, OR SUPPLIERS BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, EXEMPLARY, OR PUNITIVE DAMAGES, INCLUDING WITHOUT LIMITATION:
  (a) Loss of profits, revenue, goodwill, business opportunities, or anticipated savings;
  (b) Business interruption, network downtime, operational technology (OT/SCADA), maritime, or aeronautical disruption;
  (c) Loss, corruption, encryption, or exfiltration of data, or any ransomware/extortion payments;
  (d) Regulatory fines, administrative penalties, or sanctions imposed under NIS2, DORA, GDPR, PCI-DSS, French LPM/ANSSI, HIPAA, or other statutory regimes; or
  (e) Cost of procurement of substitute goods, services, forensic remediation, or breach notification.
3.2 AGGREGATE LIABILITY CAP: TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, VENDOR'S TOTAL CUMULATIVE LIABILITY ARISING OUT OF OR RELATED TO THIS AGREEMENT—WHETHER IN CONTRACT, TORT (INCLUDING NEGLIGENCE), STRICT LIABILITY, OR OTHERWISE—SHALL NOT EXCEED THE TOTAL LICENSE FEES ACTUALLY PAID BY CUSTOMER TO VENDOR DURING THE TWELVE (12) MONTHS IMMEDIATELY PRECEDING THE EVENT GIVING RISE TO THE CLAIM (OR EUR 1,000 FOR FREE, TRIAL, OR EVALUATION SANDBOX USE).
3.3 STATUTORY CARVE-OUT: Nothing in this Agreement limits liability to the extent such limitation is strictly prohibited by mandatory law (such as fraud, willful misconduct / dol, or gross negligence / faute lourde where non-excludable by statute).

## 4. CUSTOMER OPERATIONAL RESPONSIBILITY & AUTHORIZED USE
4.1 Customer retains sole and exclusive responsibility for:
  (a) Architecture configuration, firewall rule review, firmware verification, key custody, HSM backup, and disaster recovery;
  (b) Maintaining immutable offline backups and timely patching of third-party hardware/software (including commercial firewalls, OS kernels, navigation equipment, and flight systems);
  (c) Regulatory reporting obligations (e.g., DORA 24-hour notifications, NIS2 CSIRT reports, GDPR 72-hour notices, LPM/ANSSI filings);
  (d) Ensuring written Rules of Engagement (RoE) and explicit asset ownership before executing any Red Team, Purple Team, or adversary simulation actions.
4.2 AI-Generated Outputs & Advisory Feeds: Any AI-generated shift briefings, firewall syntax suggestions, CVE scores, or OSINT threat alerts are advisory decision-support tools only and must be reviewed and validated by qualified Customer engineers prior to production deployment.

## 5. CUSTOMER INDEMNIFICATION
5.1 Customer shall defend, indemnify, and hold harmless Vendor and its officers, engineers, and affiliates from and against any third-party claims, damages, regulatory inquiries, losses, and legal fees arising out of: (a) Customer's unauthorized scanning, Red/Purple Team testing, or network interference against third-party assets; (b) Customer's misconfiguration, failure to patch, or non-compliance with applicable law; or (c) Customer's breach of export control or sanctions regulations.

## 6. PAYMENT, TAXES, NO REFUNDS & SUBSCRIPTION RENEWAL
6.1 All invoices issued via SEPA Instant, SWIFT Wire, or tokenized enterprise card settlement are payable net thirty (30) days unless otherwise agreed in writing. All fees are non-cancelable and non-refundable once the license key or sovereign deployment package has been provisioned.
6.2 Vendor collects zero raw payment card credentials (PCI-DSS SAQ-A boundary). Customer is responsible for all applicable VAT, withholding, and sales taxes.

## 7. FORCE MAJEURE & THIRD-PARTY INFRASTRUCTURE
7.1 Vendor shall not be liable for any delay, degradation, or failure caused by events beyond its reasonable control, including submarine fiber optic cable cuts (e.g., GCF, SCF, transatlantic trunks), satellite jamming/spoofing, solar/geomagnetic events, power grid failures, acts of war or cyber warfare, strikes, or third-party cloud/ISP outages.

## 8. EXPORT CONTROLS, DATA SOVEREIGNTY & GOVERNING LAW
8.1 Cryptographic modules (including NIST FIPS 203/204 Post-Quantum Cryptography) may be subject to EU Dual-Use Regulation (EU 2021/821), French ANSSI, and US EAR export controls. Customer warrants it is not located in, or acting on behalf of, any sanctioned jurisdiction or restricted entity.
8.2 Governing Law & Venue: This Agreement is governed by the laws of France (excluding conflict-of-law rules). Any dispute not resolved amicably within thirty (30) days shall be submitted to the exclusive jurisdiction of the Commercial Court of Paris (Tribunal de Commerce de Paris) or, for international enterprise contracts, final arbitration under the ICC Rules in Paris, France.

## 9. NORMATIVE TECHNICAL STANDARDS CONFORMANCE & LEGAL ALLOCATION (IETF RFC, IEEE & ISO/IEC)
9.1 IETF RFC Protocol Conformance: The Platform implements protocol-level security controls aligned with published IETF specifications including BGP-4 & RPKI Route Origin Validation (RFC 4271, RFC 6811, RFC 8481, RFC 8205), BGP Route Leak Prevention (RFC 7908, RFC 9234), RTBH BLACKHOLE mitigation (RFC 7999), TCP-AO (RFC 5925), TLS 1.3 (RFC 8446), VXLAN/GENEVE overlays (RFC 7348, RFC 8926), Syslog & IPFIX telemetry (RFC 5424, RFC 7011), OAuth 2.0 / PKCE (RFC 6749, RFC 7636), Ed25519 digital signatures (RFC 8032), and RFC 3161 Trusted Timestamping.
9.2 IEEE Network, Time & OT Standards: Where integrated with Customer switching, optical, or substation infrastructure, the Platform supports interoperability and audit logging for IEEE 802.1AE (MACsec), IEEE 802.1X (PNAC), IEEE 802.1Q (VLAN segmentation), IEEE 802.1AX (LACP), IEEE 802.1aq (SPB), IEEE 802.3 (Carrier Ethernet), IEEE 1588 (PTP v2.1 forensic clock synchronization), and IEEE 1686 (IED cybersecurity).
9.3 ISO/IEC Governance, Forensics & Cryptographic Modules: Technical control mappings for ISO/IEC 27001:2022, ISO/IEC 27002:2022, ISO/IEC 27005, ISO/IEC 27017, ISO/IEC 27018, ISO/IEC 27035, ISO/IEC 27037 (Digital Evidence), ISO/IEC 27701, ISO/IEC 19790 / FIPS 140-3 (HSM hardware boundary), ISO/IEC 15408 (Common Criteria EAL4+), ISO/IEC 22301 (Business Continuity), ISO/IEC 62443 (Industrial OT/SCADA), ISO/IEC 10589 (IS-IS), and ISO 20022 (Financial Messaging) are supplied as technical compliance enablers. Customer retains sole responsibility for obtaining and maintaining third-party organizational audits or certifications.
9.4 Standards Body Non-Endorsement: References to IETF, IEEE, ISO, and IEC standards are strictly descriptive of technical interoperability and do not imply endorsement, warranty, or certification by any standards organization.
`;

const CLAUSE_SUMMARIES = [
  {
    number: '01',
    title: 'As-Is Software & Zero Breach-Immunity Guarantee',
    summary:
      'Platform, PQC wrappers, AI briefings, and threat feeds are provided "AS IS" without implied warranties. Explicitly states no cybersecurity tool can guarantee 100% immunity from zero-days, ransomware, RF spoofing, or nation-state attacks.',
  },
  {
    number: '02',
    title: 'Strict Limitation of Liability & Consequential Damages Waiver',
    summary:
      'Excludes all indirect, consequential, lost-profit, business-interruption, ransomware-payment, data-loss, and regulatory fine damages (NIS2, DORA, PCI-DSS, GDPR, LPM). Caps aggregate vendor liability to fees paid in the prior 12 months (or €1,000 for evaluation).',
  },
  {
    number: '03',
    title: 'Customer Operational Control & Authorized RoE Responsibility',
    summary:
      'Customer remains solely responsible for firewall/OT rule verification, offline backups, timely patching, statutory incident filings, and holding written Rules of Engagement before running Red/Purple Team simulations.',
  },
  {
    number: '04',
    title: 'Customer Indemnification & Force Majeure (Subsea / SATCOM / Cyber War)',
    summary:
      'Customer indemnifies Vendor against third-party claims from misuse or unauthorized testing. Vendor is fully excused from force majeure events including subsea cable cuts, satellite jamming, grid outages, or cyber warfare.',
  },
  {
    number: '05',
    title: 'Non-Refundable Enterprise Licensing, Export Controls & EU/Paris Venue',
    summary:
      'Fees are non-refundable upon provisioning; zero raw PAN card data stored (PCI-DSS SAQ-A). Dual-use PQC export compliance applies. Governed by French/EU commercial law with exclusive venue in Paris.',
  },
  {
    number: '06',
    title: 'IETF RFC, IEEE & ISO/IEC Normative Standards Allocation',
    summary:
      'Maps 40 normative RFC (BGP/RPKI/TLS 1.3/RFC 3161), IEEE (802.1AE/1588/1686), and ISO/IEC (27001/27037/19790/62443/22301) controls as technical enablers while assigning formal organizational audit certification to Customer.',
  },
];

export const PurchaseTermsPanel: React.FC<PurchaseTermsPanelProps> = ({
  accepted,
  onAcceptanceChange,
}) => {
  const [showFullText, setShowFullText] = useState<boolean>(false);
  const [copied, setCopied] = useState<boolean>(false);

  const handleCopyTerms = () => {
    navigator.clipboard.writeText(FULL_TERMS_MARKDOWN);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadTerms = () => {
    const blob = new Blob([FULL_TERMS_MARKDOWN], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-Terms-and-Conditions-of-Purchase-v3.1.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5 font-sans">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-start gap-2.5">
          <div className="p-2 rounded-lg bg-amber-950/70 border border-amber-800/80 text-amber-400 shrink-0">
            <Scale className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100">
              Terms and Conditions of Purchase &amp; Limitation of Liability
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Enterprise Commercial Purchase Agreement · v3.1-EU-SOVEREIGN · Liability Cap &amp; RFC / IEEE / ISO Conformance Schedule
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <button
            type="button"
            onClick={handleCopyTerms}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1.5 transition-colors"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-cyan-400" />}
            <span>{copied ? 'Copied Legal Text' : 'Copy Full Terms'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadTerms}
            className="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold flex items-center gap-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Terms (.md)</span>
          </button>
        </div>
      </div>

      {/* Counsel Review Disclaimer */}
      <div className="p-3.5 rounded-lg bg-amber-950/30 border border-amber-800/60 text-amber-200 text-xs flex items-start gap-2.5">
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          <strong className="text-amber-100">Legal Review Notice:</strong> This commercial purchase agreement template is structured to protect the vendor with standard B2B software disclaimers, indemnification, and liability caps. Because mandatory statutory rules vary by country (e.g., EU, France, UK, US), have qualified corporate legal counsel finalize it before executing binding commercial sales.
        </p>
      </div>

      {/* Key Protective Clauses Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {CLAUSE_SUMMARIES.map((clause) => (
          <div key={clause.number} className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-amber-400">CLAUSE {clause.number}</div>
            <div className="text-xs font-bold text-slate-100">{clause.title}</div>
            <p className="text-xs text-slate-400 leading-relaxed">{clause.summary}</p>
          </div>
        ))}
        <div className="p-4 rounded-xl bg-emerald-950/20 border border-emerald-900/60 flex flex-col justify-between space-y-2">
          <div className="space-y-1">
            <div className="text-[10px] font-mono font-bold text-emerald-400 flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>ENTERPRISE CLICKWRAP READY</span>
            </div>
            <div className="text-xs font-bold text-slate-100">Binding Purchase Acceptance</div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Customers must acknowledge the Limitation of Liability and Authorized RoE clauses prior to generating any commercial invoice or deployment bundle.
            </p>
          </div>
          {onAcceptanceChange && (
            <label className="flex items-start gap-2 pt-2 border-t border-emerald-900/50 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(accepted)}
                onChange={(e) => onAcceptanceChange(e.target.checked)}
                className="mt-0.5 rounded border-slate-600 bg-slate-950 text-emerald-500"
              />
              <span>I accept the Terms &amp; Conditions of Purchase, Liability Cap &amp; Standards Schedule (v3.1).</span>
            </label>
          )}
        </div>
      </div>

      {/* Expandable Full Legal Text */}
      <div className="border-t border-slate-800 pt-3">
        <button
          type="button"
          onClick={() => setShowFullText((v) => !v)}
          className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1.5 font-semibold cursor-pointer"
        >
          <FileText className="w-3.5 h-3.5" />
          <span>{showFullText ? 'Hide Full Legal Contract Text' : 'Read Complete 9-Section Legal Contract Text'}</span>
          {showFullText ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>

        {showFullText && (
          <pre className="mt-3 p-4 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 whitespace-pre-wrap leading-relaxed max-h-[420px] overflow-y-auto">
            {FULL_TERMS_MARKDOWN}
          </pre>
        )}
      </div>

      {/* Contractual Schedule A: Mapped RFC, IEEE & ISO/IEC Standards */}
      <RfcIeeeIsoStandardsMatrixPanel
        compact
        title="Schedule A — Mapped IETF RFC, IEEE & ISO/IEC Conformance Matrix"
        subtitle="Incorporated by reference under Section 9 of the Commercial Terms of Purchase (v3.1-EU-SOVEREIGN)."
      />
    </div>
  );
};
