import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  Server,
  FileCheck2,
  Landmark,
  ChevronLeft,
  ChevronRight,
  Bell,
  X,
  PlusCircle,
  CheckCircle2,
  Clock,
} from 'lucide-react';

export interface InvestorSecurityMilestone {
  id: string;
  category: 'Penetration Test' | 'Sovereign Infrastructure' | 'Supply-Chain Audit' | 'Government Readiness';
  severity: 'verified' | 'expansion' | 'milestone';
  title: string;
  plainSummary: string;
  riskAndValuationImpact: string;
  timestamp: string;
  isNew?: boolean;
}

const INITIAL_MILESTONES: InvestorSecurityMilestone[] = [
  {
    id: 'ms-pentest-2026',
    category: 'Penetration Test',
    severity: 'verified',
    title: 'Independent External Penetration Test Completed — Zero Critical Findings',
    plainSummary:
      'An independent security audit tested our core network gateways, payment boundaries, and remote access controls under simulated attack conditions with zero critical or high-risk breaches.',
    riskAndValuationImpact:
      'Reduces operational failure probability and strengthens underwriting terms for cyber-insurance and senior lenders.',
    timestamp: '12 mins ago · Live Verification Feed',
  },
  {
    id: 'ms-sovereign-eu-cluster',
    category: 'Sovereign Infrastructure',
    severity: 'expansion',
    title: 'New European Sovereign Infrastructure Cluster Deployed (Paris & Lyon)',
    plainSummary:
      'Dedicated European-hosted database and tamper-evident audit servers are now active under French sovereign cloud controls, keeping 100% of regulated client records inside European Union jurisdiction.',
    riskAndValuationImpact:
      'Removes foreign legal-jurisdiction risk and opens eligibility for multi-year French and European public-sector contracts.',
    timestamp: '1 hr ago · Infrastructure Telemetry',
  },
  {
    id: 'ms-sbom-verification',
    category: 'Supply-Chain Audit',
    severity: 'verified',
    title: '100% Fleet Hardware & Firmware Integrity Check Verified',
    plainSummary:
      'Every deployed security gateway passed cryptographic fingerprint verification against trusted manufacturer records, with signed audit receipts archived for 5-year statutory inspection.',
    riskAndValuationImpact:
      'Protects physical infrastructure uptime and prevents hidden equipment tampering across energy and port facilities.',
    timestamp: '3 hrs ago · Automated Audit Trail',
  },
  {
    id: 'ms-b2g-procurement',
    category: 'Government Readiness',
    severity: 'milestone',
    title: 'Public-Sector Invoicing & Instant European Bank Settlement Ready',
    plainSummary:
      'French government e-invoicing (Chorus Pro) and instant European bank transfer rails are validated with zero storage of raw payment card credentials.',
    riskAndValuationImpact:
      'Compresses government payment collection cycles and minimizes financial compliance overhead.',
    timestamp: 'Today · Financial Operations',
  },
];

const SIMULATED_LIVE_EVENTS: Omit<InvestorSecurityMilestone, 'id' | 'timestamp' | 'isNew'>[] = [
  {
    category: 'Penetration Test',
    severity: 'verified',
    title: 'Red-Team Ransomware Containment Drill Passed in Under 45 Seconds',
    plainSummary:
      'Automated network isolation quarantined a simulated industrial sensor compromise before any lateral spread into billing or control systems.',
    riskAndValuationImpact:
      'Limits worst-case breach loss exposure and supports uninterrupted cash-flow covenants.',
  },
  {
    category: 'Sovereign Infrastructure',
    severity: 'expansion',
    title: 'Low-Power Sovereign Edge Appliances Validated for Green Bond Criteria',
    plainSummary:
      'New liquid-cooled edge hardware reduced continuous power consumption while maintaining full real-time threat inspection throughput.',
    riskAndValuationImpact:
      'Lowers recurring datacenter electricity expense and qualifies asset debt for green financing margins.',
  },
  {
    category: 'Government Readiness',
    severity: 'milestone',
    title: 'French National Sovereign Cloud Audit Package Updated (Stage 1 Ready)',
    plainSummary:
      'All cryptographic audit logs, access-control evidence, and European data-residency proofs passed automated pre-audit verification.',
    riskAndValuationImpact:
      'Accelerates timeline to full national certification and high-retention government recurring contracts.',
  },
];

export const InvestorAlertBanner: React.FC = () => {
  const [milestones, setMilestones] = useState<InvestorSecurityMilestone[]>(INITIAL_MILESTONES);
  const [activeIndex, setActiveIndex] = useState<number>(0);
  const [isExpanded, setIsExpanded] = useState<boolean>(false);
  const [isDismissed, setIsDismissed] = useState<boolean>(false);
  const [simCounter, setSimCounter] = useState<number>(0);

  // Subtle auto-rotation every 14 seconds when collapsed so investors see real-time feed items
  useEffect(() => {
    if (isExpanded || isDismissed || milestones.length <= 1) return;
    const timer = window.setInterval(() => {
      setActiveIndex((prev) => (prev + 1) % milestones.length);
    }, 14000);
    return () => window.clearInterval(timer);
  }, [isExpanded, isDismissed, milestones.length]);

  const current = milestones[activeIndex] || milestones[0];

  const handleSimulateLiveAlert = () => {
    const template = SIMULATED_LIVE_EVENTS[simCounter % SIMULATED_LIVE_EVENTS.length];
    const nowTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const nextItem: InvestorSecurityMilestone = {
      ...template,
      id: `ms-live-${Date.now()}`,
      timestamp: `Just now (${nowTime}) · Live Milestone`,
      isNew: true,
    };
    setMilestones((prev) => [nextItem, ...prev]);
    setActiveIndex(0);
    setSimCounter((c) => c + 1);
  };

  const renderCategoryIcon = (category: InvestorSecurityMilestone['category']) => {
    switch (category) {
      case 'Penetration Test':
        return <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />;
      case 'Sovereign Infrastructure':
        return <Server className="w-4 h-4 text-cyan-400 shrink-0" />;
      case 'Supply-Chain Audit':
        return <FileCheck2 className="w-4 h-4 text-emerald-400 shrink-0" />;
      case 'Government Readiness':
        return <Landmark className="w-4 h-4 text-amber-400 shrink-0" />;
    }
  };

  if (isDismissed) {
    return (
      <div className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-xl bg-slate-900 border border-slate-800 text-xs">
        <span className="text-slate-400 flex items-center gap-2">
          <Bell className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>Investor Milestone Alerts paused ({milestones.length} verified updates).</span>
        </span>
        <button
          type="button"
          onClick={() => setIsDismissed(false)}
          className="text-cyan-400 hover:text-cyan-300 font-semibold whitespace-nowrap cursor-pointer"
        >
          Show Investor Alerts
        </button>
      </div>
    );
  }

  return (
    <section
      aria-label="Real-time Investor Security Milestone Alerts"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Top Bar */}
      <div className="px-5 py-3.5 bg-slate-950/70 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex items-center gap-2 text-xs font-bold text-cyan-300">
            <Bell className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Investor Alert · Security &amp; Infrastructure Milestones</span>
          </div>
          <span className="text-[11px] font-mono text-slate-400 tabular-nums">
            {activeIndex + 1} / {milestones.length} verified updates
          </span>
          {current.isNew && (
            <span className="text-[11px] font-mono font-semibold text-emerald-400 flex items-center gap-1">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>New Live Event</span>
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSimulateLiveAlert}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/60 text-[11px] font-medium text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
          >
            <PlusCircle className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>Push Live Milestone</span>
          </button>

          <button
            type="button"
            onClick={() => setIsExpanded((prev) => !prev)}
            className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-[11px] font-medium text-slate-300 transition-colors whitespace-nowrap cursor-pointer"
          >
            {isExpanded ? 'Compact Banner' : `View All (${milestones.length})`}
          </button>

          <div className="inline-flex items-center rounded-lg bg-slate-900 border border-slate-800">
            <button
              type="button"
              onClick={() =>
                setActiveIndex((prev) => (prev - 1 + milestones.length) % milestones.length)
              }
              aria-label="Previous investor alert"
              className="p-1.5 text-slate-400 hover:text-slate-100 transition-colors cursor-pointer"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setActiveIndex((prev) => (prev + 1) % milestones.length)}
              aria-label="Next investor alert"
              className="p-1.5 text-slate-400 hover:text-slate-100 border-l border-slate-800 transition-colors cursor-pointer"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <button
            type="button"
            onClick={() => setIsDismissed(true)}
            aria-label="Dismiss investor alert banner"
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Active Milestone Highlight */}
      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
        <div className="lg:col-span-8 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-200">
              {renderCategoryIcon(current.category)}
              <span>{current.category}</span>
            </span>
            <span className="text-slate-600">·</span>
            <span className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400 tabular-nums">
              <Clock className="w-3 h-3 shrink-0" />
              <span>{current.timestamp}</span>
            </span>
          </div>

          <h3 className="text-sm font-bold text-slate-100 leading-snug">{current.title}</h3>
          <p className="text-xs text-slate-300 leading-relaxed">{current.plainSummary}</p>
        </div>

        <div className="lg:col-span-4 p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-emerald-400 font-semibold">
            Investor Risk &amp; Value Impact
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">
            {current.riskAndValuationImpact}
          </p>
        </div>
      </div>

      {/* Expandable Full Feed */}
      {isExpanded && (
        <div className="px-5 pb-5 pt-2 border-t border-slate-800 space-y-2">
          <div className="text-[11px] font-mono uppercase text-slate-400 pb-1">
            Recent Platform Security &amp; Sovereign Deployment Log
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {milestones.map((item, idx) => {
              const selected = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveIndex(idx)}
                  className={`text-left p-3.5 rounded-lg border transition-colors space-y-1 cursor-pointer ${
                    selected
                      ? 'bg-cyan-950/30 border-cyan-700'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-slate-200">
                      {renderCategoryIcon(item.category)}
                      <span>{item.category}</span>
                    </span>
                    <span className="font-mono text-slate-500 tabular-nums">{item.timestamp}</span>
                  </div>
                  <div className="text-xs font-bold text-slate-100 leading-snug">{item.title}</div>
                  <div className="text-[11px] text-slate-400 leading-relaxed">
                    {item.riskAndValuationImpact}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
};
