import React, { useMemo, useState } from 'react';
import { Award, Calculator, CheckCircle2, Download, FileSignature, Plus } from 'lucide-react';
import {
  calculateUsptoFeeEstimate,
  UsptoEntityStatus,
  UsptoTrademarkRecord,
} from '../../data/usptoIpData';

interface UsptoFeesAdsTrademarksPanelProps {
  trademarks: UsptoTrademarkRecord[];
  onAddTrademark: (tm: UsptoTrademarkRecord) => void;
  onExportAdsPackage: (adsData: {
    applicantName: string;
    correspondenceFirm: string;
    customerNumber: string;
    inventorList: string;
    entityStatus: UsptoEntityStatus;
    claimPriorityApp: string;
    assignmentRecorded: boolean;
    estimatedTotalUsd: number;
  }) => void;
}

export const UsptoFeesAdsTrademarksPanel: React.FC<UsptoFeesAdsTrademarksPanelProps> = ({
  trademarks,
  onAddTrademark,
  onExportAdsPackage,
}) => {
  // USPTO Fee Estimator State
  const [entityStatus, setEntityStatus] = useState<UsptoEntityStatus>('SMALL');
  const [filingType, setFilingType] = useState<'PROVISIONAL_111B' | 'NON_PROVISIONAL_111A'>(
    'NON_PROVISIONAL_111A'
  );
  const [independentClaimsCount, setIndependentClaimsCount] = useState(3);
  const [totalClaimsCount, setTotalClaimsCount] = useState(20);
  const [includeTrackOne, setIncludeTrackOne] = useState(true);
  const [includeLateIds, setIncludeLateIds] = useState(false);
  const [includeFirstRce, setIncludeFirstRce] = useState(false);
  const [includeLifecycle, setIncludeLifecycle] = useState(true);
  const [trademarkClassesCount, setTrademarkClassesCount] = useState(2);

  // ADS (Form PTO/AIA/14) & Assignment State
  const [applicantName, setApplicantName] = useState('AegisCore Systems Inc.');
  const [correspondenceFirm, setCorrespondenceFirm] = useState(
    'AegisCore IP Legal & Registered Patent Counsel (USPTO Reg. Pending)'
  );
  const [customerNumber, setCustomerNumber] = useState('194820');
  const [inventorList, setInventorList] = useState('U. Moorjani (Paris, FR / US Citizen); C. Moreau (Lyon, FR)');
  const [claimPriorityApp, setClaimPriorityApp] = useState('US Provisional 63/782,190 (35 U.S.C. § 119(e))');
  const [assignmentRecorded, setAssignmentRecorded] = useState(true);

  // New Trademark Form
  const [showTmForm, setShowTmForm] = useState(false);
  const [tmMark, setTmMark] = useState('');
  const [tmClasses, setTmClasses] = useState('IC 009, IC 042');
  const [tmBasis, setTmBasis] = useState<UsptoTrademarkRecord['filingBasis']>('1(b) Intent to Use');
  const [tmGoods, setTmGoods] = useState('');

  const feeEstimate = useMemo(
    () =>
      calculateUsptoFeeEstimate({
        entityStatus,
        filingType,
        independentClaimsCount,
        totalClaimsCount,
        includeTrackOne,
        includeLateIds,
        includeFirstRce,
        includeIssueAndMaintenanceLifecycle: includeLifecycle,
        trademarkClassesCount,
      }),
    [
      entityStatus,
      filingType,
      independentClaimsCount,
      totalClaimsCount,
      includeTrackOne,
      includeLateIds,
      includeFirstRce,
      includeLifecycle,
      trademarkClassesCount,
    ]
  );

  const handleCreateTm = (e: React.FormEvent) => {
    e.preventDefault();
    if (!tmMark.trim()) return;
    const serialTail = String(300 + trademarks.length * 17).padStart(3, '0');
    onAddTrademark({
      id: `TM-${String(trademarks.length + 1).padStart(3, '0')}`,
      markText: tmMark.trim().toUpperCase(),
      markType: 'STANDARD_CHARACTER',
      serialNumber: `99/412,${serialTail}`,
      niceClasses: tmClasses
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      goodsAndServices:
        tmGoods.trim() ||
        'Downloadable and cloud-based enterprise cybersecurity, firewall orchestration, and post-quantum cryptographic software.',
      filingBasis: tmBasis,
      status: tmBasis.startsWith('1(a)') ? 'PUBLISHED_FOR_OPPOSITION' : 'ITU_EXAMINED',
      nextRenewalDeadlineUtc: '2027-09-30',
      renewalStatute: tmBasis.startsWith('1(a)')
        ? 'Statement of Use Verified · Awaiting Registration'
        : 'Statement of Use (SOU) due within 6 months of Notice of Allowance',
      specimenVerified: tmBasis.startsWith('1(a)'),
    });
    setTmMark('');
    setTmGoods('');
    setShowTmForm(false);
  };

  return (
    <div className="space-y-8">
      {/* Top 2-Column Section: Fee Calculator + ADS (PTO/AIA/14) Builder */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-start">
        {/* Left: USPTO Statutory Fee Calculator */}
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Calculator className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                USPTO Statutory Fee Estimator (37 C.F.R. § 1.16–1.20)
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400">FY 2025/2026 Schedule</span>
          </div>

          {/* Entity Status Segmented Selector */}
          <div className="space-y-1.5">
            <div className="text-[11px] text-slate-400">
              Applicant Entity Status (35 U.S.C. § 41(h) &amp; § 123)
            </div>
            <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800">
              {(
                [
                  ['MICRO', 'Micro (80% Off)'],
                  ['SMALL', 'Small (60% Off)'],
                  ['LARGE', 'Large (Standard)'],
                ] as const
              ).map(([code, label]) => (
                <button
                  key={code}
                  type="button"
                  onClick={() => setEntityStatus(code)}
                  className={`py-1.5 px-2 rounded-md text-xs font-medium cursor-pointer transition-colors ${
                    entityStatus === code
                      ? 'bg-cyan-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Filing Type & Claim Sliders */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <label className="space-y-1 block">
              <span className="text-slate-400">Patent Filing Pathway</span>
              <select
                value={filingType}
                onChange={(e) =>
                  setFilingType(e.target.value as 'PROVISIONAL_111B' | 'NON_PROVISIONAL_111A')
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
              >
                <option value="NON_PROVISIONAL_111A">Non-Provisional Utility (35 U.S.C. § 111(a))</option>
                <option value="PROVISIONAL_111B">Provisional Application (35 U.S.C. § 111(b))</option>
              </select>
            </label>

            <label className="space-y-1 block">
              <span className="text-slate-400">Trademark Nice Classes ($350/class)</span>
              <input
                type="number"
                min={0}
                max={6}
                value={trademarkClassesCount}
                onChange={(e) =>
                  setTrademarkClassesCount(Math.max(0, Math.min(6, Number(e.target.value) || 0)))
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono tabular-nums"
              />
            </label>

            {filingType === 'NON_PROVISIONAL_111A' && (
              <>
                <label className="space-y-1 block">
                  <span className="text-slate-400">
                    Independent Claims (3 included):{' '}
                    <strong className="font-mono text-slate-200 tabular-nums">
                      {independentClaimsCount}
                    </strong>
                  </span>
                  <input
                    type="range"
                    min={1}
                    max={8}
                    value={independentClaimsCount}
                    onChange={(e) => setIndependentClaimsCount(Number(e.target.value))}
                    className="w-full accent-cyan-500"
                  />
                </label>

                <label className="space-y-1 block">
                  <span className="text-slate-400">
                    Total Claims (20 included):{' '}
                    <strong className="font-mono text-slate-200 tabular-nums">
                      {totalClaimsCount}
                    </strong>
                  </span>
                  <input
                    type="range"
                    min={1}
                    max={40}
                    value={totalClaimsCount}
                    onChange={(e) => setTotalClaimsCount(Number(e.target.value))}
                    className="w-full accent-cyan-500"
                  />
                </label>
              </>
            )}
          </div>

          {/* Options */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-300">
            {filingType === 'NON_PROVISIONAL_111A' && (
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeTrackOne}
                  onChange={(e) => setIncludeTrackOne(e.target.checked)}
                  className="accent-cyan-500"
                />
                <span>Track One Prioritized Exam</span>
              </label>
            )}
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={includeLateIds}
                onChange={(e) => setIncludeLateIds(e.target.checked)}
                className="accent-cyan-500"
              />
              <span>Post-1st OA IDS (§ 1.17(p))</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={includeFirstRce}
                onChange={(e) => setIncludeFirstRce(e.target.checked)}
                className="accent-cyan-500"
              />
              <span>1st RCE Allowance Buffer</span>
            </label>
            {filingType === 'NON_PROVISIONAL_111A' && (
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeLifecycle}
                  onChange={(e) => setIncludeLifecycle(e.target.checked)}
                  className="accent-cyan-500"
                />
                <span>Include Issue + 3.5 / 7.5 / 11.5 Yr Maintenance</span>
              </label>
            )}
          </div>

          {/* Line Items Table */}
          <div className="border-t border-slate-800 pt-3 space-y-1.5 text-xs">
            {feeEstimate.lineItems.map((row) => (
              <div key={row.label} className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="text-slate-200">{row.label}</span>
                  <span className="text-[11px] font-mono text-slate-500 ml-2">
                    {row.cfrCitation}
                  </span>
                </div>
                <span className="font-mono tabular-nums text-slate-100 shrink-0">
                  ${row.amountUsd.toLocaleString('en-US')}
                </span>
              </div>
            ))}

            <div className="pt-3 mt-2 border-t border-slate-800 flex items-center justify-between">
              <div>
                <div className="text-xs font-semibold text-slate-100">
                  Estimated USPTO Government Fees
                </div>
                <div className="text-[11px] text-slate-400">
                  Initial Filing: ${feeEstimate.filingTotalUsd.toLocaleString('en-US')} ·
                  Maintenance/Issue: ${feeEstimate.lifecycleTotalUsd.toLocaleString('en-US')} ·
                  Trademarks: ${feeEstimate.trademarkTotalUsd.toLocaleString('en-US')}
                </div>
              </div>
              <div className="text-xl font-bold font-mono tabular-nums text-cyan-300">
                ${feeEstimate.grandTotalUsd.toLocaleString('en-US')}
              </div>
            </div>
          </div>
        </section>

        {/* Right: Application Data Sheet (PTO/AIA/14) & Assignment Builder */}
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <FileSignature className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                Application Data Sheet (Form PTO/AIA/14) &amp; Assignment Recordation
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400">37 C.F.R. § 1.76 &amp; § 3.21</span>
          </div>

          <div className="space-y-3 text-xs">
            <label className="space-y-1 block">
              <span className="text-slate-400">Applicant / Corporate Assignee (37 C.F.R. § 1.46)</span>
              <input
                value={applicantName}
                onChange={(e) => setApplicantName(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
              />
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="space-y-1 block sm:col-span-2">
                <span className="text-slate-400">Correspondence &amp; Patent Counsel</span>
                <input
                  value={correspondenceFirm}
                  onChange={(e) => setCorrespondenceFirm(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
                />
              </label>
              <label className="space-y-1 block">
                <span className="text-slate-400">USPTO Customer No.</span>
                <input
                  value={customerNumber}
                  onChange={(e) => setCustomerNumber(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono tabular-nums"
                />
              </label>
            </div>

            <label className="space-y-1 block">
              <span className="text-slate-400">
                Named Human Inventors (Thaler v. Vidal / 35 U.S.C. § 115 Oath &amp; Declaration)
              </span>
              <input
                value={inventorList}
                onChange={(e) => setInventorList(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
              />
            </label>

            <label className="space-y-1 block">
              <span className="text-slate-400">Domestic Benefit / Foreign Priority Claim</span>
              <input
                value={claimPriorityApp}
                onChange={(e) => setClaimPriorityApp(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </label>

            <label className="flex items-center gap-2 pt-1 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={assignmentRecorded}
                onChange={(e) => setAssignmentRecorded(e.target.checked)}
                className="accent-emerald-500"
              />
              <span>
                Include Executed Inventor-to-Assignee Patent Assignment Cover Sheet (EPAS / 37 C.F.R. § 3.21)
              </span>
            </label>
          </div>

          <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="text-[11px] text-slate-400">
              Seals ADS metadata, fee schedule, and 35 U.S.C. § 287(a) marking registry with SHA-256.
            </div>
            <button
              type="button"
              onClick={() =>
                onExportAdsPackage({
                  applicantName,
                  correspondenceFirm,
                  customerNumber,
                  inventorList,
                  entityStatus,
                  claimPriorityApp,
                  assignmentRecorded,
                  estimatedTotalUsd: feeEstimate.grandTotalUsd,
                })
              }
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download ADS Filing Package</span>
            </button>
          </div>
        </section>
      </div>

      {/* USPTO Federal Trademark Register (TSDR / Nice Classes 9 & 42) */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Award className="w-4 h-4 text-amber-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                USPTO Federal Trademark Register (Principal Register · Nice Classes 009, 042, 045)
              </h3>
              <p className="text-xs text-slate-400">
                Track Lanham Act § 1(a)/§ 1(b) serial numbers, Specimens of Use, and Section 8/15/9 statutory renewal windows.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowTmForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-amber-400" />
            <span>Log Trademark Filing</span>
          </button>
        </div>

        {showTmForm && (
          <form
            onSubmit={handleCreateTm}
            className="p-4 rounded-lg bg-slate-900 border border-slate-700 grid grid-cols-1 md:grid-cols-4 gap-3 text-xs"
          >
            <label className="space-y-1 block">
              <span className="text-slate-400">Word Mark *</span>
              <input
                required
                value={tmMark}
                onChange={(e) => setTmMark(e.target.value)}
                placeholder="e.g. AEGISGUARD"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
            <label className="space-y-1 block">
              <span className="text-slate-400">Nice Classes</span>
              <input
                value={tmClasses}
                onChange={(e) => setTmClasses(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
            <label className="space-y-1 block">
              <span className="text-slate-400">Filing Basis</span>
              <select
                value={tmBasis}
                onChange={(e) =>
                  setTmBasis(e.target.value as UsptoTrademarkRecord['filingBasis'])
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
              >
                <option value="1(a) Use in Commerce">§ 1(a) Use in Commerce</option>
                <option value="1(b) Intent to Use">§ 1(b) Intent to Use</option>
                <option value="44(e) Foreign Reg">§ 44(e) Foreign Registration</option>
              </select>
            </label>
            <div className="flex items-end gap-2">
              <button
                type="submit"
                className="flex-1 px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
              >
                Save Mark
              </button>
              <button
                type="button"
                onClick={() => setShowTmForm(false)}
                className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800 cursor-pointer"
              >
                Cancel
              </button>
            </div>
            <label className="space-y-1 block md:col-span-4">
              <span className="text-slate-400">Goods &amp; Services Description (USPTO ID Manual)</span>
              <input
                value={tmGoods}
                onChange={(e) => setTmGoods(e.target.value)}
                placeholder="Downloadable cybersecurity software; Software as a service (SAAS) featuring..."
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
              />
            </label>
          </form>
        )}

        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/40">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-slate-900/70">
                <th className="py-2.5 px-3 font-medium">Mark &amp; Serial / Reg. No.</th>
                <th className="py-2.5 px-3 font-medium">Nice Classes &amp; Goods/Services</th>
                <th className="py-2.5 px-3 font-medium">Basis &amp; Specimen</th>
                <th className="py-2.5 px-3 font-medium">Status</th>
                <th className="py-2.5 px-3 font-medium text-right">Next Statutory Deadline</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {trademarks.map((tm) => (
                <tr key={tm.id} className="hover:bg-slate-900/60 align-top">
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="font-semibold text-slate-100">{tm.markText}</div>
                    <div className="text-[11px] font-mono text-cyan-300 tabular-nums mt-0.5">
                      Ser. {tm.serialNumber}
                      {tm.registrationNumber ? ` · Reg. ${tm.registrationNumber}` : ''}
                    </div>
                  </td>
                  <td className="py-3 px-3 max-w-md">
                    <div className="font-mono text-[11px] text-slate-300">
                      {tm.niceClasses.join(' · ')}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">{tm.goodsAndServices}</div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="text-slate-200">{tm.filingBasis}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5 flex items-center gap-1">
                      {tm.specimenVerified ? (
                        <>
                          <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                          <span className="text-emerald-400">Specimen Verified</span>
                        </>
                      ) : (
                        <span className="text-amber-300">SOU Specimen Pending</span>
                      )}
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <span
                      className={`font-medium ${
                        tm.status === 'REGISTERED'
                          ? 'text-emerald-400'
                          : tm.status === 'OFFICE_ACTION_PENDING'
                          ? 'text-rose-400'
                          : 'text-amber-300'
                      }`}
                    >
                      {tm.status.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="py-3 px-3 text-right">
                    <div className="font-mono tabular-nums text-slate-200">
                      {tm.nextRenewalDeadlineUtc}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5 max-w-[240px] ml-auto">
                      {tm.renewalStatute}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
