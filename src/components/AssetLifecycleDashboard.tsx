import React, { useState, useEffect, useRef, useMemo } from 'react';
import * as d3 from 'd3';
import {
  History,
  ShieldCheck,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  Search,
  Zap,
  RotateCcw,
  Mail,
  Bell,
  Lock,
  ExternalLink,
  CalendarClock,
  FileCheck2,
  Send,
} from 'lucide-react';
import { EdrSensor, FirewallAssetLifecycle } from '../types/security';
import { INITIAL_FIREWALL_LIFECYCLES } from '../data/lifecycleAndSandboxData';
import { SupplyChainSbomModule } from './SupplyChainSbomModule';
import {
  REGULATORY_FRAMEWORKS,
  PQC_DATA_SECURITY_LAYERS,
  RegulatoryFrameworkSpec,
} from '../data/complianceAndSustainabilityData';

interface AssetLifecycleDashboardProps {
  assets?: FirewallAssetLifecycle[];
  setAssets?: React.Dispatch<React.SetStateAction<FirewallAssetLifecycle[]>>;
  edrSensors?: EdrSensor[];
  onScheduleUpdate?: (assetId: string) => void;
  onNavigateToDiscovery?: () => void;
}

interface DispatchedEmailRecord {
  messageId: string;
  dispatchedAt: string;
  from: string;
  to: string;
  subject: string;
  complianceRefs: string[];
  pqcSignature: string;
  assets: {
    id: string;
    nodeName: string;
    platform: string;
    currentFirmware: string;
    targetLtsFirmware: string;
    patchCompliance: string;
    lifecycleStage: string;
    eosDate: string;
    unpatchedCvesCount: number;
  }[];
}

interface LiveCisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  requiredAction: string;
  shortDescription: string;
}

interface LiveKevFeedState {
  loading: boolean;
  source: string;
  sourceMode: 'live' | 'verified_catalog_snapshot';
  catalogVersion: string;
  dateReleased: string;
  totalCount: number;
  fetchedAt: string;
  vulnerabilities: LiveCisaKevEntry[];
}

interface EosBucket {
  label: string;
  minMonths: number;
  maxMonths: number;
  urgency: 'critical' | 'warning' | 'planned';
  assets: (FirewallAssetLifecycle & { monthsUntilEos: number })[];
  count: number;
  cumulative: number;
}

// Compute months from reference date (today) until EoS date
function monthsUntilDate(isoDate: string): number {
  const now = new Date();
  const target = new Date(isoDate);
  const diffDays = (target.getTime() - now.getTime()) / (1000 * 60 * 60 * 24);
  return Math.max(0, Number((diffDays / 30.4375).toFixed(1)));
}

export const AssetLifecycleDashboard: React.FC<AssetLifecycleDashboardProps> = ({
  assets: propAssets,
  setAssets: propSetAssets,
  edrSensors = [],
}) => {
  const [internalAssets, setInternalAssets] = useState<FirewallAssetLifecycle[]>(INITIAL_FIREWALL_LIFECYCLES);
  const assets = propAssets || internalAssets;
  const setAssets = propSetAssets || setInternalAssets;

  const [filterCompliance, setFilterCompliance] = useState<string>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [activeCycleStage, setActiveCycleStage] = useState<number>(3);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  // Automated Admin Notification Toggle State
  const [autoNotifyEnabled, setAutoNotifyEnabled] = useState<boolean>(false);
  const [adminEmail, setAdminEmail] = useState<string>('secops-admins@enterprise.corp');
  const [emailError, setEmailError] = useState<string | null>(null);
  const [isDispatchingEmail, setIsDispatchingEmail] = useState<boolean>(false);
  const [dispatchLog, setDispatchLog] = useState<DispatchedEmailRecord[]>([]);
  const [selectedEmailPreview, setSelectedEmailPreview] = useState<DispatchedEmailRecord | null>(null);

  // D3 24-Month EoS Aging Distribution Chart State
  const d3ChartRef = useRef<SVGSVGElement | null>(null);
  const [hoveredBucket, setHoveredBucket] = useState<EosBucket | null>(null);

  // Live CISA KEV Feed State
  const [kevFeed, setKevFeed] = useState<LiveKevFeedState>({
    loading: true,
    source: 'CISA Known Exploited Vulnerabilities (KEV) Catalog',
    sourceMode: 'live',
    catalogVersion: '',
    dateReleased: '',
    totalCount: 0,
    fetchedAt: '',
    vulnerabilities: [],
  });

  // Regulatory Compliance Tab Selector
  const [activeFrameworkId, setActiveFrameworkId] = useState<RegulatoryFrameworkSpec['id']>('NIST');

  // Identify High-Risk or Legacy assets eligible for Automated Firmware Update Alerts
  const flaggedHighRiskOrLegacyAssets = useMemo(
    () =>
      assets.filter(
        (a) =>
          a.patchCompliance === 'CRITICAL_CVE' ||
          a.patchCompliance === 'EOL_WARNING' ||
          a.patchCompliance === 'PATCH_REQUIRED' ||
          a.lifecycleStage === 'Legacy' ||
          a.lifecycleStage === 'Approaching EOL'
      ),
    [assets]
  );

  // Compute 24-Month End-of-Support (EoS) Distribution Buckets (8 x 3-month windows)
  const eosBuckets = useMemo<EosBucket[]>(() => {
    const windows: { label: string; minMonths: number; maxMonths: number; urgency: 'critical' | 'warning' | 'planned' }[] = [
      { label: '0–3m', minMonths: 0, maxMonths: 3, urgency: 'critical' },
      { label: '3–6m', minMonths: 3, maxMonths: 6, urgency: 'critical' },
      { label: '6–9m', minMonths: 6, maxMonths: 9, urgency: 'warning' },
      { label: '9–12m', minMonths: 9, maxMonths: 12, urgency: 'warning' },
      { label: '12–15m', minMonths: 12, maxMonths: 15, urgency: 'planned' },
      { label: '15–18m', minMonths: 15, maxMonths: 18, urgency: 'planned' },
      { label: '18–21m', minMonths: 18, maxMonths: 21, urgency: 'planned' },
      { label: '21–24m', minMonths: 21, maxMonths: 24, urgency: 'planned' },
    ];

    let runningTotal = 0;
    return windows.map((w) => {
      const matched = assets
        .map((a) => ({ ...a, monthsUntilEos: monthsUntilDate(a.eosDate) }))
        .filter((a) => a.monthsUntilEos >= w.minMonths && a.monthsUntilEos < w.maxMonths);
      runningTotal += matched.length;
      return {
        ...w,
        assets: matched,
        count: matched.length,
        cumulative: runningTotal,
      };
    });
  }, [assets]);

  const devicesExpiringWithin24m = useMemo(
    () => eosBuckets.reduce((sum, b) => sum + b.count, 0),
    [eosBuckets]
  );

  // Fetch Real-Time CISA KEV Catalog from Server Proxy
  const fetchLiveKevCatalog = async () => {
    setKevFeed((prev) => ({ ...prev, loading: true }));
    try {
      const res = await fetch('/api/live-security/kev');
      if (res.ok) {
        const data = await res.json();
        setKevFeed({
          loading: false,
          source: data.source || 'CISA KEV Catalog',
          sourceMode: data.sourceMode || 'live',
          catalogVersion: data.catalogVersion || '',
          dateReleased: data.dateReleased || '',
          totalCount: Number(data.totalCount || 0),
          fetchedAt: data.fetchedAt || new Date().toISOString(),
          vulnerabilities: Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [],
        });
      } else {
        setKevFeed((prev) => ({ ...prev, loading: false }));
      }
    } catch {
      setKevFeed((prev) => ({ ...prev, loading: false }));
    }
  };

  useEffect(() => {
    fetchLiveKevCatalog();
  }, []);

  // Render D3-Based 24-Month End-of-Support Aging Distribution Chart
  useEffect(() => {
    if (!d3ChartRef.current) return;

    const svg = d3.select(d3ChartRef.current);
    svg.selectAll('*').remove();

    const width = 760;
    const height = 250;
    const margin = { top: 24, right: 48, bottom: 38, left: 42 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    const g = svg
      .attr('viewBox', `0 0 ${width} ${height}`)
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const x = d3
      .scaleBand<string>()
      .domain(eosBuckets.map((d) => d.label))
      .range([0, innerWidth])
      .padding(0.32);

    const maxBarCount = Math.max(3, d3.max(eosBuckets, (d) => d.count) || 3);
    const maxCum = Math.max(4, d3.max(eosBuckets, (d) => d.cumulative) || 4);

    const yBar = d3.scaleLinear().domain([0, maxBarCount]).nice().range([innerHeight, 0]);
    const yCum = d3.scaleLinear().domain([0, maxCum]).nice().range([innerHeight, 0]);

    // Horizontal hairline gridlines
    g.append('g')
      .attr('class', 'grid')
      .call(
        d3
          .axisLeft(yBar)
          .ticks(4)
          .tickSize(-innerWidth)
          .tickFormat(() => '')
      )
      .call((sel) => sel.select('.domain').remove())
      .call((sel) => sel.selectAll('.tick line').attr('stroke', '#1e293b').attr('stroke-dasharray', '3,3'));

    // X Axis (24-month countdown buckets)
    g.append('g')
      .attr('transform', `translate(0,${innerHeight})`)
      .call(d3.axisBottom(x).tickSize(0).tickPadding(10))
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#94a3b8')
          .attr('font-size', '11px')
          .attr('font-family', 'JetBrains Mono, monospace')
      );

    // Left Y Axis (Devices per 3-month window)
    g.append('g')
      .call(d3.axisLeft(yBar).ticks(4).tickFormat(d3.format('d')))
      .call((sel) => sel.select('.domain').remove())
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#94a3b8')
          .attr('font-size', '10px')
          .attr('font-family', 'JetBrains Mono, monospace')
      );

    // Right Y Axis (Cumulative EoS Devices)
    g.append('g')
      .attr('transform', `translate(${innerWidth},0)`)
      .call(d3.axisRight(yCum).ticks(4).tickFormat(d3.format('d')))
      .call((sel) => sel.select('.domain').remove())
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#38bdf8')
          .attr('font-size', '10px')
          .attr('font-family', 'JetBrains Mono, monospace')
      );

    // Axis Titles
    g.append('text')
      .attr('x', 0)
      .attr('y', -10)
      .attr('fill', '#94a3b8')
      .attr('font-size', '10px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text('Devices / Quarter');

    g.append('text')
      .attr('x', innerWidth)
      .attr('y', -10)
      .attr('text-anchor', 'end')
      .attr('fill', '#38bdf8')
      .attr('font-size', '10px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text('Cumulative EoS');

    // Urgency Color Mapping
    const barColor = (urgency: EosBucket['urgency']) =>
      urgency === 'critical' ? '#ef4444' : urgency === 'warning' ? '#f59e0b' : '#38bdf8';

    // Bars
    g.selectAll('.eos-bar')
      .data(eosBuckets)
      .enter()
      .append('rect')
      .attr('class', 'eos-bar')
      .attr('x', (d) => x(d.label) || 0)
      .attr('y', (d) => yBar(d.count))
      .attr('width', x.bandwidth())
      .attr('height', (d) => Math.max(0, innerHeight - yBar(d.count)))
      .attr('rx', 4)
      .attr('fill', (d) => barColor(d.urgency))
      .attr('fill-opacity', (d) => (d.count === 0 ? 0.15 : 0.85))
      .style('cursor', 'pointer')
      .on('mouseenter', function (_event, d) {
        d3.select(this).attr('fill-opacity', 1);
        setHoveredBucket(d);
      })
      .on('mouseleave', function (_event, d) {
        d3.select(this).attr('fill-opacity', d.count === 0 ? 0.15 : 0.85);
      });

    // Bar Count Labels
    g.selectAll('.bar-label')
      .data(eosBuckets)
      .enter()
      .append('text')
      .attr('x', (d) => (x(d.label) || 0) + x.bandwidth() / 2)
      .attr('y', (d) => yBar(d.count) - 6)
      .attr('text-anchor', 'middle')
      .attr('fill', '#e2e8f0')
      .attr('font-size', '11px')
      .attr('font-weight', '700')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => (d.count > 0 ? String(d.count) : ''));

    // Cumulative EoS Countdown Curve
    const lineGen = d3
      .line<EosBucket>()
      .x((d) => (x(d.label) || 0) + x.bandwidth() / 2)
      .y((d) => yCum(d.cumulative))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(eosBuckets)
      .attr('fill', 'none')
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 2)
      .attr('d', lineGen);

    // Cumulative Points
    g.selectAll('.cum-dot')
      .data(eosBuckets)
      .enter()
      .append('circle')
      .attr('cx', (d) => (x(d.label) || 0) + x.bandwidth() / 2)
      .attr('cy', (d) => yCum(d.cumulative))
      .attr('r', 4)
      .attr('fill', '#0f172a')
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 2)
      .style('cursor', 'pointer')
      .on('mouseenter', (_event, d) => setHoveredBucket(d));
  }, [eosBuckets]);

  // Dispatch Simulated 'Firmware Update Available' Admin Email via Backend Route
  const dispatchFirmwareAlertEmail = async (overrideAssets?: FirewallAssetLifecycle[]) => {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(adminEmail.trim())) {
      setEmailError('Enter a valid enterprise administrator email address.');
      return;
    }

    const targets = overrideAssets || flaggedHighRiskOrLegacyAssets;
    if (targets.length === 0) {
      setActionNotice('All appliances are compliant — no high-risk or legacy alerts needed.');
      setTimeout(() => setActionNotice(null), 3500);
      return;
    }

    setEmailError(null);
    setIsDispatchingEmail(true);

    try {
      const res = await fetch('/api/lifecycle/notify-admins', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          recipientEmail: adminEmail.trim(),
          flaggedAssets: targets,
        }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        setEmailError(errData.error || 'Failed to dispatch firmware alert email.');
        return;
      }

      const record: DispatchedEmailRecord = await res.json();
      setDispatchLog((prev) => [record, ...prev]);
      setSelectedEmailPreview(record);
      setActionNotice(
        `Firmware Update Available email dispatched to ${record.to} (${record.assets.length} high-risk / legacy assets)`
      );
      setTimeout(() => setActionNotice(null), 4500);
    } catch {
      setEmailError('Network error while contacting alert dispatch service.');
    } finally {
      setIsDispatchingEmail(false);
    }
  };

  const handleToggleAutoNotify = () => {
    const nextEnabled = !autoNotifyEnabled;
    setAutoNotifyEnabled(nextEnabled);
    if (nextEnabled) {
      dispatchFirmwareAlertEmail();
    } else {
      setActionNotice('Automated enterprise firmware notification policy paused.');
      setTimeout(() => setActionNotice(null), 3000);
    }
  };

  const filteredAssets = assets.filter((a) => {
    const matchesCompliance = filterCompliance === 'all' || a.patchCompliance === filterCompliance;
    const matchesSearch =
      a.nodeName.toLowerCase().includes(searchTerm.toLowerCase()) ||
      a.hardwareModel.toLowerCase().includes(searchTerm.toLowerCase()) ||
      a.platform.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesCompliance && matchesSearch;
  });

  const compliantCount = assets.filter((a) => a.patchCompliance === 'COMPLIANT').length;
  const criticalCount = assets.filter((a) => a.patchCompliance === 'CRITICAL_CVE').length;
  const eolWarningCount = assets.filter(
    (a) => a.patchCompliance === 'EOL_WARNING' || a.lifecycleStage === 'Legacy'
  ).length;
  const patchRequiredCount = assets.filter((a) => a.patchCompliance === 'PATCH_REQUIRED').length;

  const handleAdvanceWave = () => {
    if (activeCycleStage < 5) {
      const nextStage = activeCycleStage + 1;
      setActiveCycleStage(nextStage);
      setAssets((prev) =>
        prev.map((a) => {
          if (a.patchCompliance !== 'COMPLIANT') {
            return {
              ...a,
              deploymentProgressPct: Math.min(100, a.deploymentProgressPct + 25),
              updateCycleStatus:
                nextStage === 4 ? 'Pilot Rollout' : nextStage === 5 ? 'Up to Date' : 'Sandbox Canary',
              patchCompliance: nextStage === 5 ? 'COMPLIANT' : a.patchCompliance,
              unpatchedCvesCount: nextStage === 5 ? 0 : a.unpatchedCvesCount,
            };
          }
          return a;
        })
      );
      setActionNotice(`Deployment cycle advanced to Stage ${nextStage}. Signed PQC firmware waves updating.`);
      setTimeout(() => setActionNotice(null), 3500);
    }
  };

  const handleRollbackWave = () => {
    setActiveCycleStage(1);
    setActionNotice('Firmware rollout reverted to Stage 1 (Staging Validation). Production baseline intact.');
    setTimeout(() => setActionNotice(null), 3500);
  };

  const STAGE_NAMES = [
    { num: 1, title: '1. Staging Validation', desc: 'ML-DSA-65 signature & SHA3-512 image seal check' },
    { num: 2, title: '2. Sandbox Canary', desc: 'Virtual sandbox replay against live production flows' },
    { num: 3, title: '3. Pilot Rollout', desc: 'Internal IT/OT DMZ canary appliance deployment' },
    { num: 4, title: '4. Production Enforce', desc: 'Multi-OS state table reload across border & DC cores' },
    { num: 5, title: '5. Post-Patch Audit', desc: 'Zero dropped sessions & CISA KEV CVE verification' },
  ];

  const activeFramework =
    REGULATORY_FRAMEWORKS.find((f) => f.id === activeFrameworkId) || REGULATORY_FRAMEWORKS[0];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <History className="w-5 h-5 text-cyan-400" />
            Asset Lifecycle, 24-Month EoS Radar & Regulatory Compliance
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            IT, Datacenter & OT/ICS hardware End-of-Support forecasting, automated high-risk firmware alerting, live CISA KEV cross-checks, and PQC data security governance
          </p>
        </div>

        {actionNotice && (
          <div className="px-3 py-1.5 bg-emerald-950 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center gap-1.5 font-mono">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>{actionNotice}</span>
          </div>
        )}
      </div>

      {/* Aggregate KPI Strip (Flat Hairline Grid, Tabular Numerals) */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-800 rounded-xl bg-slate-900 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-400">Managed Fleet Assets</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
            {assets.length}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-0.5">IT · Datacenter · DMZ · OT</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">Patch Compliance</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-1">
            {((compliantCount / assets.length) * 100).toFixed(0)}%
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-0.5">
            {compliantCount} of {assets.length} current LTS
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">High-Risk / Legacy Flagged</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-red-400 mt-1">
            {flaggedHighRiskOrLegacyAssets.length}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-0.5">
            {criticalCount} Critical CVE · {eolWarningCount} Legacy/EOL
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">EoS Within 24 Months</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-400 mt-1">
            {devicesExpiringWithin24m}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-0.5">
            Tracked in D3 aging chart
          </div>
        </div>

        <div className="p-4 col-span-2 lg:col-span-1">
          <div className="text-xs text-slate-400">Live CISA KEV Catalog</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300 mt-1">
            {kevFeed.loading ? '...' : kevFeed.totalCount.toLocaleString()}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-0.5">
            {kevFeed.sourceMode === 'live' ? 'Live cisa.gov sync' : 'Verified KEV catalog'}
          </div>
        </div>
      </div>

      {/* ROW 1: D3 24-Month End-of-Support Aging Distribution Chart + Automated Admin Notification Control */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        {/* Left 7 Cols: D3-Based 24-Month End-of-Support Aging Distribution Chart */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <CalendarClock className="w-4 h-4 text-cyan-400" />
                24-Month End-of-Support (EoS) Aging Distribution
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                D3 countdown histogram & cumulative trajectory of appliances reaching vendor End-of-Support over the next 8 quarters
              </p>
            </div>

            <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400 shrink-0">
              <span className="text-red-400">0–6m Critical</span>
              <span>·</span>
              <span className="text-amber-400">6–12m Warning</span>
              <span>·</span>
              <span className="text-cyan-400">12–24m Planned</span>
            </div>
          </div>

          <div className="w-full overflow-x-auto">
            <svg ref={d3ChartRef} className="w-full h-[250px] min-w-[520px]" />
          </div>

          {/* Interactive D3 Bucket Detail Readout */}
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-xs">
            {hoveredBucket ? (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="font-semibold text-cyan-300">
                    Horizon {hoveredBucket.label} · {hoveredBucket.count} device{hoveredBucket.count === 1 ? '' : 's'} reaching EoS (Cumulative: {hoveredBucket.cumulative})
                  </span>
                  <span className="text-slate-400 uppercase">{hoveredBucket.urgency}</span>
                </div>
                {hoveredBucket.assets.length === 0 ? (
                  <p className="text-slate-400 text-[11px]">
                    No managed hardware appliances scheduled to cross End-of-Support in this quarter.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono text-slate-300">
                    {hoveredBucket.assets.map((a) => (
                      <span key={a.id}>
                        <strong className="text-slate-100">{a.nodeName}</strong> ({a.eosDate} · {a.monthsUntilEos}m left · {a.lifecycleStage})
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono">
                <span>Hover any bar or cumulative point to inspect appliances reaching End-of-Support in that window.</span>
                <span className="text-slate-300 tabular-nums">{devicesExpiringWithin24m} total in 24m</span>
              </div>
            )}
          </div>
        </div>

        {/* Right 5 Cols: Automated 'Firmware Update Available' Admin Email Notification Control */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex items-start justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Bell className="w-4 h-4 text-cyan-400" />
                  Automated Firmware Alert Dispatch
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Automatically email enterprise admins when high-risk or legacy assets have a verified firmware update available
                </p>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={autoNotifyEnabled}
                onClick={handleToggleAutoNotify}
                disabled={isDispatchingEmail}
                className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
                  autoNotifyEnabled
                    ? 'bg-emerald-950 text-emerald-300 border-emerald-700'
                    : 'bg-slate-950 text-slate-400 border-slate-700 hover:text-slate-200'
                }`}
              >
                {autoNotifyEnabled ? 'Auto-Alert: ON' : 'Auto-Alert: OFF'}
              </button>
            </div>

            {/* Admin Recipient Email & Trigger */}
            <div className="space-y-2">
              <label htmlFor="admin-alert-email" className="text-xs font-medium text-slate-300 block">
                Enterprise Admin Notification Recipient
              </label>
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <Mail className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="admin-alert-email"
                    type="email"
                    value={adminEmail}
                    onChange={(e) => setAdminEmail(e.target.value)}
                    placeholder="secops-admins@enterprise.corp"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <button
                  type="button"
                  disabled={isDispatchingEmail}
                  onClick={() => dispatchFirmwareAlertEmail()}
                  className="px-3.5 py-2 text-xs font-semibold bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 text-slate-950 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Send className="w-3.5 h-3.5" />
                  {isDispatchingEmail ? 'Sending...' : 'Send Alert'}
                </button>
              </div>
              {emailError && <div className="text-xs text-red-400">{emailError}</div>}
              <div className="text-[11px] font-mono text-slate-400">
                Targeting <span className="text-amber-300 font-semibold">{flaggedHighRiskOrLegacyAssets.length} flagged assets</span> (Critical CVE, EOL Warning, Patch Required, or Legacy) · Signed with ML-DSA-65
              </div>
            </div>

            {/* Simulated Email Preview / Dispatch Log */}
            {selectedEmailPreview ? (
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5 text-xs font-mono">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <span className="text-emerald-400 font-semibold">Dispatched Alert Email</span>
                  <span className="text-[10px] text-slate-400">
                    {new Date(selectedEmailPreview.dispatchedAt).toLocaleTimeString()}
                  </span>
                </div>
                <div className="space-y-1 text-[11px]">
                  <div className="text-slate-400">
                    To: <span className="text-slate-100">{selectedEmailPreview.to}</span>
                  </div>
                  <div className="text-slate-400">
                    Subject: <span className="text-cyan-300">{selectedEmailPreview.subject}</span>
                  </div>
                  <div className="text-slate-400">
                    Mandates: <span className="text-slate-300">{selectedEmailPreview.complianceRefs.join(' · ')}</span>
                  </div>
                </div>

                <div className="max-h-32 overflow-y-auto divide-y divide-slate-800/80 border-t border-slate-800 pt-1.5">
                  {selectedEmailPreview.assets.map((a) => (
                    <div key={a.id} className="py-1.5 flex items-center justify-between gap-2 text-[11px]">
                      <div className="min-w-0">
                        <span className="text-slate-100 font-semibold block truncate">{a.nodeName}</span>
                        <span className="text-slate-400 block truncate">
                          {a.currentFirmware} → <span className="text-cyan-300">{a.targetLtsFirmware}</span>
                        </span>
                      </div>
                      <span className="text-amber-300 shrink-0 tabular-nums">EoS {a.eosDate}</span>
                    </div>
                  ))}
                </div>

                <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-800 truncate">
                  PQC Seal: {selectedEmailPreview.pqcSignature}
                </div>
              </div>
            ) : (
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 space-y-1.5">
                <div className="font-semibold text-slate-200">No alert emails dispatched in this session</div>
                <p className="text-[11px] leading-relaxed">
                  Enable <strong className="text-slate-200">Auto-Alert: ON</strong> or click <strong className="text-slate-200">Send Alert</strong> to trigger a signed &apos;Firmware Update Available&apos; notification for all {flaggedHighRiskOrLegacyAssets.length} high-risk and legacy appliances.
                </p>
              </div>
            )}
          </div>

          {dispatchLog.length > 1 && (
            <div className="text-[11px] font-mono text-slate-400 pt-2 border-t border-slate-800 flex items-center justify-between">
              <span>Session Dispatches: {dispatchLog.length}</span>
              <span className="text-emerald-400">Audit Logged (NIS2 / DORA)</span>
            </div>
          )}
        </div>
      </div>

      {/* ROW 2: Post-Quantum Cryptography (PQC) Data Security & 5-Framework Compliance Matrix (NIST, NIS2, ANSSI, PCI-DSS, DORA) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left 6 Cols: PQC Data Security Architecture */}
        <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                Post-Quantum Cryptography (PQC) Data Security
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                NIST FIPS 203/204/205 & ANSSI Hybrid Transition controls defending against Harvest-Now-Decrypt-Later (HNDL)
              </p>
            </div>
          </div>

          <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950">
            {PQC_DATA_SECURITY_LAYERS.map((layer) => (
              <div key={layer.id} className="p-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-100">{layer.domain}</span>
                  <span className="font-mono text-cyan-300 font-semibold">{layer.nistStandard}</span>
                </div>
                <div className="text-xs font-mono text-slate-200">{layer.algorithmSuite}</div>
                <div className="text-[11px] text-slate-400 leading-relaxed">
                  Hybrid Pair: <span className="text-slate-300 font-mono">{layer.hybridClassicalPair}</span> · {layer.threatMitigated}
                </div>
                <div className="flex items-center justify-between gap-3 pt-1 text-[11px] font-mono">
                  <span className="text-slate-400 truncate">{layer.complianceAlignment.join(' · ')}</span>
                  <span className="text-emerald-400 font-semibold tabular-nums shrink-0">
                    {layer.enforcedCoveragePct}% Enforced
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right 6 Cols: NIST, NIS2, ANSSI, PCI-DSS & DORA Compliance Governance */}
        <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <FileCheck2 className="w-4 h-4 text-emerald-400" />
                Regulatory Compliance Governance
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Live technical control alignment across NIST, NIS2, ANSSI, PCI-DSS v4.0.1, and DORA
              </p>
            </div>
          </div>

          {/* 5 Interactive Framework Selector Tabs */}
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
            {REGULATORY_FRAMEWORKS.map((fw) => (
              <button
                key={fw.id}
                type="button"
                onClick={() => setActiveFrameworkId(fw.id)}
                className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  activeFrameworkId === fw.id
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {fw.code} · {fw.readinessPct}%
              </button>
            ))}
          </div>

          <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div>
                <div className="text-xs font-bold text-slate-100">{activeFramework.fullName}</div>
                <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                  {activeFramework.jurisdiction} · {activeFramework.effectiveVersion}
                </div>
              </div>
              <span className="text-sm font-bold font-mono tabular-nums text-emerald-400">
                {activeFramework.readinessPct}% Ready
              </span>
            </div>

            <div className="divide-y divide-slate-800/80">
              {activeFramework.keyMandates.map((m, idx) => (
                <div key={idx} className="py-2.5 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs font-mono">
                    <span className="font-semibold text-cyan-300">{m.articleOrReq}</span>
                    <span className="text-emerald-400 text-[11px]">{m.status}</span>
                  </div>
                  <div className="text-xs text-slate-200">{m.requirement}</div>
                  <div className="text-[11px] text-slate-400">
                    Enforced Control: <span className="text-slate-300">{m.aegisEnforcement}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* ROW 2.5: Supply Chain Security Module (SBOM & Manufacturer Firmware Hash Verification) */}
      <SupplyChainSbomModule assets={assets} edrSensors={edrSensors} />

      {/* ROW 3: Live Authoritative CISA KEV Cross-Reference Feed */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div>
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              Authoritative CISA Known Exploited Vulnerabilities (KEV) Cross-Check
            </h2>
            <p className="text-xs text-slate-400 mt-0.5 font-mono">
              Source: {kevFeed.source} · Catalog {kevFeed.catalogVersion || 'Loading...'} ·{' '}
              {kevFeed.sourceMode === 'live' ? 'Live cisa.gov JSON Feed' : 'Verified Factual KEV Snapshot'}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <a
              href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-cyan-300 bg-slate-950 border border-slate-800 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <span>cisa.gov/kev</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
            <button
              type="button"
              onClick={fetchLiveKevCatalog}
              disabled={kevFeed.loading}
              className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${kevFeed.loading ? 'animate-spin' : ''}`} />
              <span>Sync KEV</span>
            </button>
          </div>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950 font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                <th className="py-2.5 px-3">CVE ID</th>
                <th className="py-2.5 px-3">Vendor & Product</th>
                <th className="py-2.5 px-3">Vulnerability</th>
                <th className="py-2.5 px-3">Date Added</th>
                <th className="py-2.5 px-3">CISA Due Date</th>
                <th className="py-2.5 px-3">Ransomware Use</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {kevFeed.vulnerabilities.slice(0, 6).map((v) => (
                <tr key={v.cveID} className="hover:bg-slate-900/60">
                  <td className="py-2.5 px-3 font-bold text-red-400 whitespace-nowrap">{v.cveID}</td>
                  <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                    {v.vendorProject} · {v.product}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 max-w-md truncate" title={v.shortDescription}>
                    {v.vulnerabilityName}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 tabular-nums whitespace-nowrap">{v.dateAdded}</td>
                  <td className="py-2.5 px-3 text-amber-300 tabular-nums whitespace-nowrap">{v.dueDate}</td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className={v.knownRansomwareCampaignUse === 'Known' ? 'text-red-400 font-semibold' : 'text-slate-400'}>
                      {v.knownRansomwareCampaignUse}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* UPDATE DEPLOYMENT CYCLE PROGRESS TRACKER */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-slate-800">
          <div>
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Zap className="w-4 h-4 text-cyan-400" />
              Automated Firmware & Patch Update Deployment Cycle Tracker
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Multi-wave canary rollout with ML-DSA-65 cryptographic verification across IT, Datacenter, and OT/ICS appliances
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleRollbackWave}
              className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Rollback Wave
            </button>
            <button
              type="button"
              onClick={handleAdvanceWave}
              disabled={activeCycleStage >= 5}
              className="px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <ArrowRight className="w-3.5 h-3.5" />
              {activeCycleStage >= 5 ? 'All Waves Enforced' : 'Advance Next Rollout Stage'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-5 gap-3 pt-1">
          {STAGE_NAMES.map((stage) => {
            const isCompleted = stage.num < activeCycleStage;
            const isCurrent = stage.num === activeCycleStage;

            return (
              <div
                key={stage.num}
                className={`p-3.5 rounded-lg border flex flex-col justify-between space-y-2 transition-colors ${
                  isCurrent
                    ? 'bg-slate-800/80 border-cyan-500/70'
                    : isCompleted
                      ? 'bg-slate-950 border-emerald-900/60'
                      : 'bg-slate-950/60 border-slate-800 opacity-65'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between text-[11px] font-mono mb-1">
                    <span className="text-slate-400">Stage 0{stage.num}</span>
                    <span
                      className={
                        isCurrent
                          ? 'text-cyan-300 font-semibold'
                          : isCompleted
                            ? 'text-emerald-400 font-semibold'
                            : 'text-slate-500'
                      }
                    >
                      {isCurrent ? 'Active' : isCompleted ? 'Done' : 'Pending'}
                    </span>
                  </div>
                  <h3 className="text-xs font-bold text-slate-100">{stage.title}</h3>
                </div>
                <p className="text-[11px] text-slate-400 leading-tight">{stage.desc}</p>
              </div>
            );
          })}
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: 'all', label: `All Appliances (${assets.length})` },
            { id: 'COMPLIANT', label: `Compliant (${compliantCount})` },
            { id: 'CRITICAL_CVE', label: `Critical CVE (${criticalCount})` },
            { id: 'EOL_WARNING', label: `EOL Warning (${assets.filter((a) => a.patchCompliance === 'EOL_WARNING').length})` },
            { id: 'PATCH_REQUIRED', label: `Patch Required (${patchRequiredCount})` },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterCompliance(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                filterCompliance === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search appliance, model, or platform..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60"
          />
        </div>
      </div>

      {/* Comprehensive Asset Lifecycle Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                <th className="py-3 px-4">Appliance & Domain</th>
                <th className="py-3 px-4">Hardware Chassis</th>
                <th className="py-3 px-4">Current Firmware</th>
                <th className="py-3 px-4">Target LTS Release</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">CVEs</th>
                <th className="py-3 px-4">End-of-Support (EoS)</th>
                <th className="py-3 px-4">Rollout & Notify</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredAssets.map((asset) => {
                const isCritical = asset.patchCompliance === 'CRITICAL_CVE';
                const isEolWarning = asset.patchCompliance === 'EOL_WARNING' || asset.lifecycleStage === 'Legacy';
                const isCompliant = asset.patchCompliance === 'COMPLIANT';
                const monthsLeft = monthsUntilDate(asset.eosDate);

                return (
                  <tr key={asset.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="font-bold text-slate-100 block">{asset.nodeName}</span>
                      <span className="text-[11px] text-cyan-400">{asset.platform}</span>
                    </td>

                    <td className="py-3 px-4 text-slate-300 whitespace-nowrap">{asset.hardwareModel}</td>

                    <td className="py-3 px-4 text-slate-200 whitespace-nowrap font-semibold">
                      {asset.currentFirmware}
                    </td>

                    <td className="py-3 px-4 text-cyan-300 whitespace-nowrap">{asset.targetLtsFirmware}</td>

                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`font-semibold ${
                          isCritical
                            ? 'text-red-400'
                            : isEolWarning
                              ? 'text-amber-400'
                              : isCompliant
                                ? 'text-emerald-400'
                                : 'text-cyan-300'
                        }`}
                      >
                        {asset.patchCompliance.replace('_', ' ')}
                      </span>
                    </td>

                    <td className="py-3 px-4 tabular-nums whitespace-nowrap">
                      <span className={`font-bold ${asset.unpatchedCvesCount > 0 ? 'text-red-400' : 'text-slate-400'}`}>
                        {asset.unpatchedCvesCount}
                      </span>
                    </td>

                    <td className="py-3 px-4 tabular-nums whitespace-nowrap">
                      <span className="text-slate-100 block">{asset.eosDate}</span>
                      <span
                        className={`text-[10px] block ${
                          monthsLeft <= 6
                            ? 'text-red-400 font-bold'
                            : monthsLeft <= 12
                              ? 'text-amber-400 font-semibold'
                              : 'text-slate-400'
                        }`}
                      >
                        {monthsLeft} mo left · {asset.lifecycleStage}
                      </span>
                    </td>

                    <td className="py-3 px-4 tabular-nums whitespace-nowrap min-w-[165px]">
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-[10px]">
                          <span className="text-slate-400">{asset.updateCycleStatus}</span>
                          <span className="text-cyan-400 font-bold">{asset.deploymentProgressPct}%</span>
                        </div>
                        <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={asset.deploymentProgressPct === 100 ? 'h-full bg-emerald-500' : 'h-full bg-cyan-500'}
                            style={{ width: `${asset.deploymentProgressPct}%` }}
                          />
                        </div>
                        {!isCompliant && (
                          <button
                            type="button"
                            onClick={() => dispatchFirmwareAlertEmail([asset])}
                            className="text-[10px] text-cyan-400 hover:text-cyan-300 underline underline-offset-2"
                          >
                            Email Firmware Alert
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
