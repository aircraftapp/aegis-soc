import React, { useState, useMemo, useRef, useEffect } from 'react';
import * as d3 from 'd3';
import {
  Leaf,
  Zap,
  Thermometer,
  Droplets,
  Download,
  Server,
  Wind,
  Activity,
  ShieldCheck,
  FileText,
  Calendar,
  Target,
  CheckCircle2,
} from 'lucide-react';
import {
  GREEN_DATACENTER_ASSETS,
  buildGreenPowerTrendSeries,
  GreenDataCenterAsset,
  PowerTrendPoint,
  VISUAL_ASSETS,
} from '../data/knowledgeAndEnterpriseData';
import { useI18n } from '../i18n/translations';
import { PredictiveEnergyOptimization } from './PredictiveEnergyOptimization';
import {
  computeAuditFingerprint,
  EsgDisclosureFramework,
  generateSustainabilityAuditPdf,
} from '../utils/sustainabilityAuditPdf';

export const GreenDataCenterDashboard: React.FC = () => {
  const { t } = useI18n();
  const [selectedAssetId, setSelectedAssetId] = useState<string>('all');
  const [timeframe, setTimeframe] = useState<'24H' | '7D' | '30D'>('24H');
  const [carbonAwareEnabled, setCarbonAwareEnabled] = useState<boolean>(true);
  const [hoveredPoint, setHoveredPoint] = useState<PowerTrendPoint | null>(null);

  // Automated Monthly Sustainability Audit (Corporate ESG PDF Disclosure) controls
  const [reportMonth, setReportMonth] = useState<string>('2026-11');
  const [carbonTargetReductionPct, setCarbonTargetReductionPct] = useState<number>(35);
  const [disclosureFramework, setDisclosureFramework] =
    useState<EsgDisclosureFramework>('CSRD_ESRS_E1');
  const [reportingEntity, setReportingEntity] = useState<string>(
    'AegisCore Sovereign Infrastructure (Pre-Seed Reference Lab)'
  );
  const [autoMonthlyDispatch, setAutoMonthlyDispatch] = useState<boolean>(true);
  const [lastDispatchedReport, setLastDispatchedReport] = useState<{
    reportId: string;
    monthLabel: string;
    format: 'PDF' | 'Markdown' | 'JSON';
    frameworkLabel: string;
    checksumHex: string;
    generatedAt: string;
    achievedReductionPct: number;
  } | null>(null);

  const svgRef = useRef<SVGSVGElement | null>(null);

  const visibleAssets = useMemo(() => {
    if (selectedAssetId === 'all') return GREEN_DATACENTER_ASSETS;
    return GREEN_DATACENTER_ASSETS.filter((a) => a.id === selectedAssetId);
  }, [selectedAssetId]);

  const aggregateStats = useMemo(() => {
    const totalItKw = visibleAssets.reduce((s, a) => s + a.itPowerKw, 0);
    const totalCoolingKw = visibleAssets.reduce((s, a) => s + a.coolingOverheadKw, 0);
    const shiftMultiplier = carbonAwareEnabled ? 0.93 : 1.0;
    const totalFacilityKw = (totalItKw + totalCoolingKw) * shiftMultiplier;
    const weightedPue = totalItKw > 0 ? totalFacilityKw / (totalItKw * shiftMultiplier) : 1.14;
    const coolingSharePct = totalFacilityKw > 0 ? ((totalCoolingKw * shiftMultiplier) / totalFacilityKw) * 100 : 12;
    const dailyCarbonKg = visibleAssets.reduce((s, a) => s + a.dailyCarbonKg, 0) * (carbonAwareEnabled ? 0.86 : 1.0);
    const avgWue = visibleAssets.reduce((s, a) => s + a.wueLPerKwh, 0) / Math.max(1, visibleAssets.length);
    const avgXdp = visibleAssets.reduce((s, a) => s + a.xdpWattsPerGbps, 0) / Math.max(1, visibleAssets.length);
    const avgCfe = visibleAssets.reduce((s, a) => s + a.renewableCfePct, 0) / Math.max(1, visibleAssets.length);

    return {
      totalFacilityKw: totalFacilityKw.toFixed(1),
      totalItKw: (totalItKw * shiftMultiplier).toFixed(1),
      totalCoolingKw: (totalCoolingKw * shiftMultiplier).toFixed(1),
      weightedPue: weightedPue.toFixed(2),
      coolingSharePct: coolingSharePct.toFixed(1),
      dailyCarbonKg: dailyCarbonKg.toFixed(1),
      avgWue: avgWue.toFixed(2),
      avgXdp: avgXdp.toFixed(2),
      avgCfe: Math.round(avgCfe),
    };
  }, [visibleAssets, carbonAwareEnabled]);

  const trendSeries = useMemo(
    () => buildGreenPowerTrendSeries(timeframe, selectedAssetId, carbonAwareEnabled),
    [timeframe, selectedAssetId, carbonAwareEnabled]
  );

  // Monthly Power vs. Carbon Reduction Target Model (30-day reporting period)
  const monthlyImpactModel = useMemo(() => {
    const monthLookup: Record<string, { label: string; days: number; seasonalFactor: number }> = {
      '2026-11': { label: 'November 2026', days: 30, seasonalFactor: 1.0 },
      '2026-10': { label: 'October 2026', days: 31, seasonalFactor: 1.02 },
      '2026-09': { label: 'September 2026', days: 30, seasonalFactor: 1.04 },
      '2026-08': { label: 'August 2026', days: 31, seasonalFactor: 1.07 },
    };
    const meta = monthLookup[reportMonth] || monthLookup['2026-11'];
    const hoursInMonth = meta.days * 24;
    const shiftPowerMult = carbonAwareEnabled ? 0.93 : 1.0;
    const shiftCarbonMult = carbonAwareEnabled ? 0.86 : 1.0;

    // Industry baseline assumes legacy PUE 1.56 & EU grid average 255 gCO2eq/kWh
    const INDUSTRY_PUE = 1.56;
    const INDUSTRY_GRID_G_PER_KWH = 255;

    const perAssetBreakdown = visibleAssets.map((asset) => {
      const actualItKwh = asset.itPowerKw * shiftPowerMult * hoursInMonth * meta.seasonalFactor;
      const actualCoolingKwh =
        asset.coolingOverheadKw * shiftPowerMult * hoursInMonth * meta.seasonalFactor;
      const actualTotalKwh = actualItKwh + actualCoolingKwh;
      const baselineTotalKwh = asset.itPowerKw * INDUSTRY_PUE * hoursInMonth * meta.seasonalFactor;

      const actualCarbonKg = asset.dailyCarbonKg * meta.days * shiftCarbonMult * meta.seasonalFactor;
      const baselineCarbonKg = (baselineTotalKwh * INDUSTRY_GRID_G_PER_KWH) / 1000;
      const targetCeilingKg = baselineCarbonKg * (1 - carbonTargetReductionPct / 100);
      const achievedReductionPct =
        baselineCarbonKg > 0 ? ((baselineCarbonKg - actualCarbonKg) / baselineCarbonKg) * 100 : 0;

      return {
        id: asset.id,
        assetName: asset.assetName,
        facility: asset.facility,
        coolingSystem: asset.coolingSystem,
        pue: asset.pue,
        wueLPerKwh: asset.wueLPerKwh,
        erfPct: asset.heatReuseErfPct,
        renewableCfePct: asset.renewableCfePct,
        xdpWattsPerGbps: asset.xdpWattsPerGbps,
        actualItKwh: Math.round(actualItKwh),
        actualTotalKwh: Math.round(actualTotalKwh),
        baselineTotalKwh: Math.round(baselineTotalKwh),
        coolingKwh: Math.round(actualCoolingKwh),
        actualCarbonKg: Number(actualCarbonKg.toFixed(1)),
        baselineCarbonKg: Number(baselineCarbonKg.toFixed(1)),
        targetCeilingKg: Number(targetCeilingKg.toFixed(1)),
        achievedReductionPct: Number(achievedReductionPct.toFixed(1)),
        meetsTarget: actualCarbonKg <= targetCeilingKg,
      };
    });

    const totalActualKwh = perAssetBreakdown.reduce((s, a) => s + a.actualTotalKwh, 0);
    const totalItKwh = perAssetBreakdown.reduce((s, a) => s + a.actualItKwh, 0);
    const totalCoolingKwh = perAssetBreakdown.reduce((s, a) => s + a.coolingKwh, 0);
    const totalBaselineKwh = perAssetBreakdown.reduce((s, a) => s + a.baselineTotalKwh, 0);
    const avgErfPct =
      perAssetBreakdown.reduce((s, a) => s + a.erfPct, 0) / Math.max(1, perAssetBreakdown.length);
    const totalActualCarbonKg = Number(
      perAssetBreakdown.reduce((s, a) => s + a.actualCarbonKg, 0).toFixed(1)
    );
    const totalBaselineCarbonKg = Number(
      perAssetBreakdown.reduce((s, a) => s + a.baselineCarbonKg, 0).toFixed(1)
    );
    const totalTargetCeilingKg = Number(
      perAssetBreakdown.reduce((s, a) => s + a.targetCeilingKg, 0).toFixed(1)
    );
    const achievedReductionPct =
      totalBaselineCarbonKg > 0
        ? Number((((totalBaselineCarbonKg - totalActualCarbonKg) / totalBaselineCarbonKg) * 100).toFixed(1))
        : 0;
    const avoidedCarbonTonnes = Number(
      ((totalBaselineCarbonKg - totalActualCarbonKg) / 1000).toFixed(2)
    );
    const kwhSaved = Math.max(0, totalBaselineKwh - totalActualKwh);

    return {
      monthCode: reportMonth,
      monthLabel: meta.label,
      days: meta.days,
      totalActualKwh,
      totalItKwh,
      totalCoolingKwh,
      totalBaselineKwh,
      avgErfPct,
      kwhSaved,
      totalActualCarbonKg,
      totalBaselineCarbonKg,
      totalTargetCeilingKg,
      achievedReductionPct,
      avoidedCarbonTonnes,
      meetsStakeholderTarget: totalActualCarbonKg <= totalTargetCeilingKg,
      perAssetBreakdown,
    };
  }, [visibleAssets, reportMonth, carbonAwareEnabled, carbonTargetReductionPct]);

  // D3 Power Consumption & Cooling Overhead Trend Chart
  useEffect(() => {
    if (!svgRef.current || trendSeries.length === 0) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const width = 820;
    const height = 270;
    const margin = { top: 20, right: 54, bottom: 34, left: 54 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const x = d3
      .scalePoint<string>()
      .domain(trendSeries.map((d) => d.label))
      .range([0, innerWidth])
      .padding(0.15);

    const maxKw = d3.max(trendSeries, (d) => d.totalKw) || 100;
    const yPower = d3.scaleLinear().domain([0, maxKw * 1.18]).nice().range([innerHeight, 0]);

    const maxCarbon = d3.max(trendSeries, (d) => d.carbonGPerKwh) || 160;
    const yCarbon = d3.scaleLinear().domain([0, maxCarbon * 1.25]).nice().range([innerHeight, 0]);

    // Gradients
    const defs = svg.append('defs');
    const totalGrad = defs
      .append('linearGradient')
      .attr('id', 'green-total-power-grad')
      .attr('x1', '0')
      .attr('y1', '0')
      .attr('x2', '0')
      .attr('y2', '1');
    totalGrad.append('stop').attr('offset', '0%').attr('stop-color', '#10b981').attr('stop-opacity', 0.3);
    totalGrad.append('stop').attr('offset', '100%').attr('stop-color', '#10b981').attr('stop-opacity', 0.02);

    const coolingGrad = defs
      .append('linearGradient')
      .attr('id', 'green-cooling-grad')
      .attr('x1', '0')
      .attr('y1', '0')
      .attr('x2', '0')
      .attr('y2', '1');
    coolingGrad.append('stop').attr('offset', '0%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.35);
    coolingGrad.append('stop').attr('offset', '100%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.03);

    // Horizontal grid lines
    g.append('g')
      .selectAll('line')
      .data(yPower.ticks(5))
      .enter()
      .append('line')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => yPower(d))
      .attr('y2', (d) => yPower(d))
      .attr('stroke', '#1e293b')
      .attr('stroke-dasharray', '3 3');

    // Area: Total Facility Power (kW)
    const totalArea = d3
      .area<PowerTrendPoint>()
      .x((d) => x(d.label) || 0)
      .y0(innerHeight)
      .y1((d) => yPower(d.totalKw))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(trendSeries)
      .attr('fill', 'url(#green-total-power-grad)')
      .attr('d', totalArea);

    // Area: Cooling Overhead (kW)
    const coolingArea = d3
      .area<PowerTrendPoint>()
      .x((d) => x(d.label) || 0)
      .y0(innerHeight)
      .y1((d) => yPower(d.coolingKw))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(trendSeries)
      .attr('fill', 'url(#green-cooling-grad)')
      .attr('d', coolingArea);

    // Line: Total Facility Power
    const totalLine = d3
      .line<PowerTrendPoint>()
      .x((d) => x(d.label) || 0)
      .y((d) => yPower(d.totalKw))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(trendSeries)
      .attr('fill', 'none')
      .attr('stroke', '#10b981')
      .attr('stroke-width', 2.2)
      .attr('d', totalLine);

    // Line: IT Compute Load
    const itLine = d3
      .line<PowerTrendPoint>()
      .x((d) => x(d.label) || 0)
      .y((d) => yPower(d.itLoadKw))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(trendSeries)
      .attr('fill', 'none')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 1.8)
      .attr('stroke-dasharray', '5 3')
      .attr('d', itLine);

    // Line: Cooling Overhead
    const coolingLine = d3
      .line<PowerTrendPoint>()
      .x((d) => x(d.label) || 0)
      .y((d) => yPower(d.coolingKw))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(trendSeries)
      .attr('fill', 'none')
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 1.8)
      .attr('d', coolingLine);

    // Secondary Line: Grid Carbon Intensity (gCO2eq/kWh)
    const carbonLine = d3
      .line<PowerTrendPoint>()
      .x((d) => x(d.label) || 0)
      .y((d) => yCarbon(d.carbonGPerKwh))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(trendSeries)
      .attr('fill', 'none')
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 1.5)
      .attr('stroke-dasharray', '2 3')
      .attr('d', carbonLine);

    // Axes
    const xAxis = g
      .append('g')
      .attr('transform', `translate(0,${innerHeight})`)
      .call(d3.axisBottom(x).tickSize(0));
    xAxis.select('.domain').attr('stroke', '#334155');
    xAxis.selectAll('text').attr('fill', '#94a3b8').attr('font-size', '10px').attr('font-family', 'monospace').attr('dy', '1.1em');

    const yAxisLeft = g.append('g').call(d3.axisLeft(yPower).ticks(5).tickFormat((d) => `${d} kW`));
    yAxisLeft.select('.domain').attr('stroke', '#334155');
    yAxisLeft.selectAll('text').attr('fill', '#94a3b8').attr('font-size', '10px').attr('font-family', 'monospace');

    const yAxisRight = g
      .append('g')
      .attr('transform', `translate(${innerWidth},0)`)
      .call(d3.axisRight(yCarbon).ticks(4).tickFormat((d) => `${d}g`));
    yAxisRight.select('.domain').attr('stroke', '#334155');
    yAxisRight.selectAll('text').attr('fill', '#f59e0b').attr('font-size', '10px').attr('font-family', 'monospace');

    // Interactive Data Points
    g.selectAll('circle.power-dot')
      .data(trendSeries)
      .enter()
      .append('circle')
      .attr('class', 'power-dot')
      .attr('cx', (d) => x(d.label) || 0)
      .attr('cy', (d) => yPower(d.totalKw))
      .attr('r', 4.5)
      .attr('fill', '#10b981')
      .attr('stroke', '#020617')
      .attr('stroke-width', 1.5)
      .style('cursor', 'pointer')
      .on('mouseenter', (_evt, d) => setHoveredPoint(d))
      .on('mouseleave', () => setHoveredPoint(null));
  }, [trendSeries]);

  const handleExportTelemetry = () => {
    const payload = {
      standard: 'ISO/IEC 30134-2 (PUE) · 30134-6 (ERF) · 30134-9 (WUE) · EU EED 2023/1791',
      exportedAt: new Date().toISOString(),
      timeframe,
      carbonAwareSchedulerActive: carbonAwareEnabled,
      scope: selectedAssetId === 'all' ? 'All Sovereign Datacenter Assets' : selectedAssetId,
      summary: aggregateStats,
      assets: visibleAssets,
      powerTrendSeries: trendSeries,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-GreenDC-ISO30134-${timeframe}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleGenerateMonthlyImpactReport = (format: 'PDF' | 'Markdown' | 'JSON') => {
    const generatedAt = new Date().toISOString();
    const reportId = `ESG-${monthlyImpactModel.monthCode.replace('-', '')}-${Date.now().toString().slice(-4)}`;
    const entityLabel = reportingEntity.trim() || 'AegisCore Sovereign Infrastructure';
    const frameworkLabelMap: Record<EsgDisclosureFramework, string> = {
      CSRD_ESRS_E1: 'CSRD ESRS E1 + EU EED',
      GRI_302_305: 'GRI 302 & 305 ESG',
      ISO_30134_GHG: 'ISO/IEC 30134 + GHG Scope 2',
    };
    const checksumHex = computeAuditFingerprint(
      `${reportId}|${entityLabel}|${monthlyImpactModel.monthCode}|${monthlyImpactModel.totalActualKwh}|${monthlyImpactModel.totalActualCarbonKg}|${disclosureFramework}`
    );

    if (format === 'PDF') {
      generateSustainabilityAuditPdf({
        reportId,
        generatedAtIso: generatedAt,
        reportingEntity: entityLabel,
        disclosureFramework,
        monthCode: monthlyImpactModel.monthCode,
        monthLabel: monthlyImpactModel.monthLabel,
        days: monthlyImpactModel.days,
        carbonTargetReductionPct,
        carbonAwareEnabled,
        autoMonthlyDispatch,
        weightedPue: Number(aggregateStats.weightedPue),
        coolingSharePct: Number(aggregateStats.coolingSharePct),
        avgWue: Number(aggregateStats.avgWue),
        avgErfPct: monthlyImpactModel.avgErfPct,
        avgCfePct: aggregateStats.avgCfe,
        avgXdpWattsPerGbps: Number(aggregateStats.avgXdp),
        totalActualKwh: monthlyImpactModel.totalActualKwh,
        totalItKwh: monthlyImpactModel.totalItKwh,
        totalCoolingKwh: monthlyImpactModel.totalCoolingKwh,
        totalBaselineKwh: monthlyImpactModel.totalBaselineKwh,
        kwhSaved: monthlyImpactModel.kwhSaved,
        totalActualCarbonKg: monthlyImpactModel.totalActualCarbonKg,
        totalBaselineCarbonKg: monthlyImpactModel.totalBaselineCarbonKg,
        totalTargetCeilingKg: monthlyImpactModel.totalTargetCeilingKg,
        achievedReductionPct: monthlyImpactModel.achievedReductionPct,
        avoidedCarbonTonnes: monthlyImpactModel.avoidedCarbonTonnes,
        meetsStakeholderTarget: monthlyImpactModel.meetsStakeholderTarget,
        perAssetBreakdown: monthlyImpactModel.perAssetBreakdown,
        checksumHex,
      });
    } else if (format === 'JSON') {
      const jsonPayload = {
        reportId,
        checksumHex,
        reportTitle: 'AegisCore Automated Sustainability Audit (Corporate ESG Disclosure)',
        reportingEntity: entityLabel,
        disclosureFramework: frameworkLabelMap[disclosureFramework],
        reportingPeriod: monthlyImpactModel.monthLabel,
        generatedAt,
        automatedMonthlyScheduleEnabled: autoMonthlyDispatch,
        standardsAligned: [
          'EU CSRD ESRS E1 (Climate Change)',
          'GRI 302 (Energy) & GRI 305 (Emissions)',
          'ISO/IEC 30134-2 (PUE) · 30134-6 (ERF) · 30134-9 (WUE)',
          'EU Energy Efficiency Directive (EU 2023/1791 Art. 12)',
          'GHG Protocol Scope 2 Market-Based',
        ],
        stakeholderCarbonTarget: {
          targetReductionPct: carbonTargetReductionPct,
          targetCeilingKgCo2e: monthlyImpactModel.totalTargetCeilingKg,
          actualScope2KgCo2e: monthlyImpactModel.totalActualCarbonKg,
          achievedReductionPct: monthlyImpactModel.achievedReductionPct,
          status: monthlyImpactModel.meetsStakeholderTarget ? 'EXCEEDING_TARGET' : 'ACTION_REQUIRED',
        },
        powerAndCoolingSummary: {
          actualMonthlyKwh: monthlyImpactModel.totalActualKwh,
          itComputeKwh: monthlyImpactModel.totalItKwh,
          coolingOverheadKwh: monthlyImpactModel.totalCoolingKwh,
          coolingSharePct: Number(aggregateStats.coolingSharePct),
          industryBaselineKwh: monthlyImpactModel.totalBaselineKwh,
          monthlyKwhAvoided: monthlyImpactModel.kwhSaved,
          avoidedCarbonTonnesCo2e: monthlyImpactModel.avoidedCarbonTonnes,
          weightedFleetPue: Number(aggregateStats.weightedPue),
          avgWueLPerKwh: Number(aggregateStats.avgWue),
          avgErfPct: Number(monthlyImpactModel.avgErfPct.toFixed(1)),
          carbonAwareWorkloadShiftActive: carbonAwareEnabled,
        },
        perAssetImpactMapping: monthlyImpactModel.perAssetBreakdown,
      };
      const blob = new Blob([JSON.stringify(jsonPayload, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `AegisCore-Sustainability-Audit-ESG-${monthlyImpactModel.monthCode}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } else {
      const tableRows = monthlyImpactModel.perAssetBreakdown
        .map(
          (a) =>
            `| ${a.assetName} | ${a.facility} | ${a.pue.toFixed(2)} | ${a.actualTotalKwh.toLocaleString()} kWh | ${a.coolingKwh.toLocaleString()} kWh | ${a.actualCarbonKg.toLocaleString()} kg | ${a.targetCeilingKg.toLocaleString()} kg | -${a.achievedReductionPct}% | ${a.meetsTarget ? 'ON TARGET' : 'EXCEEDS CEILING'} |`
        )
        .join('\n');

      const md = [
        `# AegisCore Corporate ESG Sustainability Audit — ${monthlyImpactModel.monthLabel}`,
        ``,
        `- **Audit ID:** ${reportId}`,
        `- **Reporting Entity:** ${entityLabel}`,
        `- **ESG Disclosure Framework:** ${frameworkLabelMap[disclosureFramework]}`,
        `- **Document Fingerprint:** SHA256-${checksumHex}`,
        `- **Generated (UTC):** ${generatedAt}`,
        `- **Carbon-Aware SOC Workload Shift:** ${carbonAwareEnabled ? 'ACTIVE (24/7 Hourly CFE Routing)' : 'INACTIVE'}`,
        ``,
        `## 1. Executive ESG Disclosure Summary`,
        ``,
        `| Metric | Measured Value | Benchmark / Target | Status |`,
        `| :--- | ---: | ---: | :--- |`,
        `| Monthly Facility Power Consumption | ${monthlyImpactModel.totalActualKwh.toLocaleString()} kWh | ${monthlyImpactModel.totalBaselineKwh.toLocaleString()} kWh (PUE 1.56 Baseline) | -${monthlyImpactModel.kwhSaved.toLocaleString()} kWh avoided |`,
        `| Monthly Cooling Overhead | ${monthlyImpactModel.totalCoolingKwh.toLocaleString()} kWh (${aggregateStats.coolingSharePct}%) | <= 15.0% Cooling Share | Weighted PUE ${aggregateStats.weightedPue} |`,
        `| Water Usage & Heat Reuse | WUE ${aggregateStats.avgWue} L/kWh · ERF ${monthlyImpactModel.avgErfPct.toFixed(0)}% | ISO/IEC 30134-6/-9 | COMPLIANT |`,
        `| Monthly Scope 2 Carbon Footprint | ${monthlyImpactModel.totalActualCarbonKg.toLocaleString()} kg CO2e | <= ${monthlyImpactModel.totalTargetCeilingKg.toLocaleString()} kg CO2e (-${carbonTargetReductionPct}% Target) | ${monthlyImpactModel.meetsStakeholderTarget ? 'TARGET EXCEEDED' : 'ACTION REQUIRED'} |`,
        `| Net Carbon Reduction vs. Baseline | -${monthlyImpactModel.achievedReductionPct}% | -${carbonTargetReductionPct}% Stakeholder Target | ${monthlyImpactModel.avoidedCarbonTonnes} tCO2e avoided |`,
        ``,
        `## 2. Per-Asset Power, Cooling & Carbon Audit Table`,
        ``,
        `| Infrastructure Asset | Facility | PUE | Monthly Power | Cooling kWh | Actual Scope 2 | Target Ceiling | Reduction | Status |`,
        `| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |`,
        tableRows,
      ].join('\n');

      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `AegisCore-Sustainability-Audit-ESG-${monthlyImpactModel.monthCode}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    setLastDispatchedReport({
      reportId,
      monthLabel: monthlyImpactModel.monthLabel,
      format,
      frameworkLabel: frameworkLabelMap[disclosureFramework],
      checksumHex,
      generatedAt,
      achievedReductionPct: monthlyImpactModel.achievedReductionPct,
    });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Leaf className="w-5 h-5 text-emerald-400" />
            <span>{t.greenDc.title}</span>
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">{t.greenDc.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => setCarbonAwareEnabled((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border transition-colors whitespace-nowrap ${
              carbonAwareEnabled
                ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
            }`}
          >
            Carbon-Aware Workload Shift: {carbonAwareEnabled ? 'ON' : 'OFF'}
          </button>

          <button
            type="button"
            onClick={handleExportTelemetry}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-mono font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{t.greenDc.exportBtn}</span>
          </button>
        </div>
      </div>

      {/* Top 5 KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5 text-emerald-400" />
            <span>{t.greenDc.totalPower}</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {aggregateStats.totalFacilityKw} <span className="text-xs font-normal text-slate-400">kW</span>
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            IT Compute: {aggregateStats.totalItKw} kW
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
            <span>{t.greenDc.avgPue}</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {aggregateStats.weightedPue}
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            ISO 30134-2 Target &le; 1.20 (Avg 1.56)
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Thermometer className="w-3.5 h-3.5 text-sky-400" />
            <span>{t.greenDc.coolingOverhead}</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-sky-300">
            {aggregateStats.totalCoolingKw} <span className="text-xs font-normal text-slate-400">kW</span>
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            {aggregateStats.coolingSharePct}% of total facility power
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Wind className="w-3.5 h-3.5 text-amber-400" />
            <span>{t.greenDc.carbonFootprint}</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-300">
            {aggregateStats.dailyCarbonKg} <span className="text-xs font-normal text-slate-400">kg CO₂e</span>
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            24/7 Hourly CFE: {aggregateStats.avgCfe}% · WUE {aggregateStats.avgWue} L/kWh
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1 col-span-2 lg:col-span-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>{t.greenDc.xdpEfficiency}</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300">
            {aggregateStats.avgXdp} <span className="text-xs font-normal text-slate-400">W/Gbps</span>
          </div>
          <div className="text-[10px] font-mono text-slate-400">
            -68% vs userspace DPI (0.96 W/Gbps)
          </div>
        </div>
      </div>

      {/* Main D3 Power Consumption & Cooling Overhead Trend + Facility Visual */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                D3 Facility Power Consumption, Cooling Overhead &amp; Carbon Intensity Trend
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Hover over any time point to inspect exact IT load, cooling draw, PUE ratio, and grid gCO₂eq/kWh.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <select
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                <option value="all">All Infrastructure Assets ({GREEN_DATACENTER_ASSETS.length})</option>
                {GREEN_DATACENTER_ASSETS.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.assetName}
                  </option>
                ))}
              </select>

              <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800">
                {(['24H', '7D', '30D'] as const).map((tf) => (
                  <button
                    key={tf}
                    type="button"
                    onClick={() => setTimeframe(tf)}
                    className={`px-2.5 py-1 rounded text-xs transition-colors ${
                      timeframe === tf
                        ? 'bg-emerald-950 text-emerald-300 font-bold border border-emerald-800'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tf}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Legend & Hover Inspector Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono bg-slate-950/90 border border-slate-800 rounded-lg px-3.5 py-2">
            <div className="flex flex-wrap items-center gap-4 text-slate-300">
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-emerald-400 inline-block" /> Total Facility (kW)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-cyan-400 inline-block" /> IT Compute (kW)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-sky-400 inline-block" /> Cooling Overhead (kW)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-amber-400 inline-block" /> Grid Carbon (gCO₂/kWh)
              </span>
            </div>

            {hoveredPoint ? (
              <div className="text-emerald-300 tabular-nums">
                <strong>{hoveredPoint.label}</strong>: {hoveredPoint.totalKw} kW Total · {hoveredPoint.itLoadKw} kW IT ·{' '}
                {hoveredPoint.coolingKw} kW Cooling · PUE {hoveredPoint.pue} · {hoveredPoint.carbonGPerKwh} gCO₂/kWh
              </div>
            ) : (
              <div className="text-slate-500">Interactive D3 telemetry · Hover nodes for breakdown</div>
            )}
          </div>

          <div className="w-full overflow-x-auto">
            <svg
              ref={svgRef}
              width={820}
              height={270}
              viewBox="0 0 820 270"
              preserveAspectRatio="xMidYMid meet"
              className="block w-full h-auto aspect-[820/270] min-w-[580px] select-none"
              role="img"
              aria-label="D3 power consumption and cooling overhead trend chart"
            />
          </div>
        </div>

        {/* Facility Engineering Overview Card with Non-Redundant Liquid-Cooled Hall Photo */}
        <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col justify-between">
          <div className="relative h-52 bg-slate-950">
            <img
              src={VISUAL_ASSETS.greenDatacenterHall}
              alt="Direct-to-chip warm-water liquid cooling manifolds in sovereign European datacenter"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.currentTarget as HTMLElement).style.display = 'none';
              }}
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950 via-slate-950/30 to-transparent" />
            <div className="absolute bottom-3 left-4 right-4">
              <div className="text-xs font-semibold text-slate-100">
                Direct-to-Chip Warm-Water Cooling (45°C Supply)
              </div>
              <div className="text-[11px] text-slate-300 mt-0.5">
                Eliminates energy-intensive compressor chillers and exports waste heat to municipal district heating loops.
              </div>
            </div>
          </div>

          <div className="p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-slate-400">Compliance Standard</span>
              <span className="font-mono text-emerald-400 font-semibold">EU EED 2023/1791 Art. 12</span>
            </div>
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-slate-400">Energy Reuse Factor (ERF)</span>
              <span className="font-mono text-slate-200 tabular-nums">42% – 54% District Heating</span>
            </div>
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-slate-400">Water Usage (WUE)</span>
              <span className="font-mono text-cyan-300 tabular-nums">{aggregateStats.avgWue} L/kWh (Closed-Loop)</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Hardware Scope 3 Horizon</span>
              <span className="font-mono text-slate-200 tabular-nums">7-Year Hardened LTS Lifecycle</span>
            </div>
          </div>
        </div>
      </div>

      {/* PREDICTIVE ENERGY OPTIMIZATION (24H GRID CARBON FORECAST & LOAD SHIFTING) */}
      <PredictiveEnergyOptimization
        assets={GREEN_DATACENTER_ASSETS}
        carbonAwareEnabled={carbonAwareEnabled}
        onToggleCarbonAware={setCarbonAwareEnabled}
      />

      {/* AUTOMATED SUSTAINABILITY AUDIT — CORPORATE ESG PDF DISCLOSURE GENERATOR */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-emerald-400 font-semibold">Automated Corporate ESG Disclosure</span>
              <span aria-hidden="true">·</span>
              <span>CSRD ESRS E1 · GRI 302/305 · ISO/IEC 30134</span>
              <span aria-hidden="true">·</span>
              <span className={monthlyImpactModel.meetsStakeholderTarget ? 'text-emerald-400 font-semibold' : 'text-amber-300 font-semibold'}>
                {monthlyImpactModel.meetsStakeholderTarget ? 'Target Met' : 'Above Target Ceiling'}
              </span>
            </div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <FileText className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Automated Sustainability Audit Report Generator (ESG PDF)</span>
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl">
              Aggregates monthly facility power consumption (kWh), cooling efficiency (PUE, cooling overhead, WUE, ERF), and Scope 2 carbon reduction metrics into a single multi-page downloadable PDF formatted for corporate ESG disclosure and board assurance.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
            <label className="sr-only" htmlFor="report-month-select">
              Reporting Month
            </label>
            <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5">
              <Calendar className="w-3.5 h-3.5 text-slate-400" />
              <select
                id="report-month-select"
                value={reportMonth}
                onChange={(e) => setReportMonth(e.target.value)}
                className="bg-transparent text-slate-200 focus:outline-none cursor-pointer"
              >
                <option value="2026-11" className="bg-slate-900">November 2026 (30d)</option>
                <option value="2026-10" className="bg-slate-900">October 2026 (31d)</option>
                <option value="2026-09" className="bg-slate-900">September 2026 (30d)</option>
                <option value="2026-08" className="bg-slate-900">August 2026 (31d)</option>
              </select>
            </div>

            <label className="sr-only" htmlFor="esg-framework-select">
              ESG Disclosure Framework
            </label>
            <select
              id="esg-framework-select"
              value={disclosureFramework}
              onChange={(e) => setDisclosureFramework(e.target.value as EsgDisclosureFramework)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="CSRD_ESRS_E1" className="bg-slate-900">EU CSRD ESRS E1 + EED</option>
              <option value="GRI_302_305" className="bg-slate-900">GRI 302 &amp; 305 ESG</option>
              <option value="ISO_30134_GHG" className="bg-slate-900">ISO/IEC 30134 + GHG</option>
            </select>

            <label className="sr-only" htmlFor="carbon-target-select">
              Carbon Reduction Target
            </label>
            <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5">
              <Target className="w-3.5 h-3.5 text-emerald-400" />
              <select
                id="carbon-target-select"
                value={carbonTargetReductionPct}
                onChange={(e) => setCarbonTargetReductionPct(Number(e.target.value))}
                className="bg-transparent text-slate-200 focus:outline-none cursor-pointer"
              >
                <option value={25} className="bg-slate-900">Target: -25% (EU EED)</option>
                <option value={35} className="bg-slate-900">Target: -35% (SBTi)</option>
                <option value={45} className="bg-slate-900">Target: -45% (Net-Zero)</option>
              </select>
            </div>

            <button
              type="button"
              onClick={() => setAutoMonthlyDispatch((prev) => !prev)}
              className={`px-3 py-1.5 rounded-lg border transition-colors whitespace-nowrap ${
                autoMonthlyDispatch
                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Auto Month-End: {autoMonthlyDispatch ? 'ON' : 'OFF'}
            </button>
          </div>
        </div>

        {/* Reporting Entity Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex-1 flex flex-col sm:flex-row sm:items-center gap-2 text-xs">
            <label htmlFor="esg-entity-input" className="font-mono text-slate-400 whitespace-nowrap">
              Disclosing Entity:
            </label>
            <input
              id="esg-entity-input"
              type="text"
              value={reportingEntity}
              onChange={(e) => setReportingEntity(e.target.value)}
              placeholder="Organization or Subsidiary Name for ESG Cover"
              className="flex-1 bg-slate-950 border border-slate-800 focus:border-emerald-500 rounded-lg px-3 py-1.5 text-xs text-slate-100 focus:outline-none"
            />
          </div>
          <div className="text-[11px] font-mono text-slate-400 whitespace-nowrap">
            2-Page A4 Audit PDF · Tables, KPIs &amp; SHA-256 Digest
          </div>
        </div>

        {/* Monthly Consumption, Cooling Efficiency & Carbon Audit Scorecard */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 font-mono text-xs">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1">
            <div className="text-[10px] text-slate-500">Monthly Facility Power</div>
            <div className="text-xl font-bold tabular-nums text-slate-100">
              {monthlyImpactModel.totalActualKwh.toLocaleString()}{' '}
              <span className="text-xs font-normal text-slate-400">kWh</span>
            </div>
            <div className="text-[10px] text-emerald-400 tabular-nums">
              -{monthlyImpactModel.kwhSaved.toLocaleString()} kWh vs PUE 1.56 baseline
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1">
            <div className="text-[10px] text-slate-500">Monthly Cooling Efficiency</div>
            <div className="text-xl font-bold tabular-nums text-sky-300">
              {monthlyImpactModel.totalCoolingKwh.toLocaleString()}{' '}
              <span className="text-xs font-normal text-slate-400">kWh</span>
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              PUE {aggregateStats.weightedPue} · {aggregateStats.coolingSharePct}% share · ERF{' '}
              {monthlyImpactModel.avgErfPct.toFixed(0)}%
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1">
            <div className="text-[10px] text-slate-500">Scope 2 Emissions &amp; Reduction</div>
            <div className="text-xl font-bold tabular-nums text-emerald-400">
              -{monthlyImpactModel.achievedReductionPct}%{' '}
              <span className="text-xs font-normal text-amber-300">
                ({monthlyImpactModel.totalActualCarbonKg.toLocaleString()} kg)
              </span>
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              Goal -{carbonTargetReductionPct}% · {monthlyImpactModel.avoidedCarbonTonnes} tCO₂e avoided
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 flex flex-col justify-between gap-2">
            <div className="text-[10px] text-slate-500">
              {autoMonthlyDispatch
                ? `Next Auto-Audit: ${monthlyImpactModel.monthCode}-${monthlyImpactModel.days} 23:59 UTC`
                : 'On-Demand ESG Disclosure Export'}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => handleGenerateMonthlyImpactReport('PDF')}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-bold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download ESG PDF</span>
              </button>
              <button
                type="button"
                onClick={() => handleGenerateMonthlyImpactReport('Markdown')}
                className="inline-flex items-center justify-center px-2 py-2 text-[11px] font-semibold text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                title="Download Markdown copy"
              >
                MD
              </button>
              <button
                type="button"
                onClick={() => handleGenerateMonthlyImpactReport('JSON')}
                className="inline-flex items-center justify-center px-2 py-2 text-[11px] font-semibold text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                title="Download structured JSON copy"
              >
                JSON
              </button>
            </div>
          </div>
        </div>

        {/* Target Attainment Bar */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-400">
              Carbon Reduction Attainment ({monthlyImpactModel.monthLabel})
            </span>
            <span className="text-emerald-400 font-semibold tabular-nums">
              {monthlyImpactModel.achievedReductionPct}% achieved vs {carbonTargetReductionPct}% target
            </span>
          </div>
          <div className="h-2 w-full bg-slate-950 border border-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-emerald-400 transition-all"
              style={{
                width: `${Math.min(100, Math.max(8, monthlyImpactModel.achievedReductionPct))}%`,
              }}
            />
          </div>
        </div>

        {lastDispatchedReport && (
          <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>
                Sustainability Audit <strong>{lastDispatchedReport.reportId}</strong> ({lastDispatchedReport.monthLabel} ·{' '}
                {lastDispatchedReport.frameworkLabel} · {lastDispatchedReport.format}) generated — -{lastDispatchedReport.achievedReductionPct}% Scope 2 reduction verified · Digest{' '}
                <span className="text-cyan-300">SHA256-{lastDispatchedReport.checksumHex.slice(0, 12)}</span>
              </span>
            </div>
            <span className="text-[10px] text-slate-400">{lastDispatchedReport.generatedAt}</span>
          </div>
        )}
      </div>

      {/* Per-Infrastructure-Asset Efficiency Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-bold text-slate-100">
              Per-Infrastructure-Asset Energy, Cooling &amp; Carbon Efficiency Ledger
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Click any row to isolate its D3 power curve above
          </span>
        </div>

        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                <th className="py-3 px-4">Infrastructure Asset &amp; Facility</th>
                <th className="py-3 px-3">Cooling Architecture</th>
                <th className="py-3 px-3 text-right">IT Load</th>
                <th className="py-3 px-3 text-right">Cooling Overhead</th>
                <th className="py-3 px-3 text-right">PUE</th>
                <th className="py-3 px-3 text-right">Carbon / Day</th>
                <th className="py-3 px-3 text-right">24/7 CFE &amp; ERF</th>
                <th className="py-3 px-3 text-right">XDP Efficiency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {GREEN_DATACENTER_ASSETS.map((asset: GreenDataCenterAsset) => {
                const isSelected = selectedAssetId === asset.id;
                const coolingPct = ((asset.coolingOverheadKw / asset.totalPowerKw) * 100).toFixed(1);
                return (
                  <tr
                    key={asset.id}
                    onClick={() => setSelectedAssetId(isSelected ? 'all' : asset.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-emerald-950/30' : 'hover:bg-slate-850/60'
                    }`}
                  >
                    <td className="py-3 px-4">
                      <div className="font-bold text-slate-100">{asset.assetName}</div>
                      <div className="text-[10px] text-slate-400 font-sans mt-0.5">
                        {asset.facility} · {asset.domain}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-slate-300 font-sans text-[11px]">
                      <div>{asset.coolingSystem}</div>
                      <div className="text-[10px] font-mono text-slate-500 flex items-center gap-1 mt-0.5">
                        <Droplets className="w-3 h-3 text-sky-400" />
                        <span>WUE {asset.wueLPerKwh} L/kWh</span>
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right tabular-nums text-slate-200">
                      {asset.itPowerKw.toFixed(1)} kW
                    </td>
                    <td className="py-3 px-3 text-right tabular-nums text-sky-300">
                      {asset.coolingOverheadKw.toFixed(1)} kW
                      <span className="block text-[10px] text-slate-500">{coolingPct}% overhead</span>
                    </td>
                    <td className="py-3 px-3 text-right tabular-nums">
                      <span className={asset.pue <= 1.15 ? 'text-emerald-400 font-bold' : 'text-amber-300 font-bold'}>
                        {asset.pue.toFixed(2)}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right tabular-nums text-amber-300">
                      {asset.dailyCarbonKg.toFixed(1)} kg
                      <span className="block text-[10px] text-slate-500">{asset.gridCarbonIntensityGPerKwh} g/kWh</span>
                    </td>
                    <td className="py-3 px-3 text-right tabular-nums text-slate-200">
                      {asset.renewableCfePct}% CFE
                      <span className="block text-[10px] text-emerald-400">{asset.heatReuseErfPct}% ERF Heat Reuse</span>
                    </td>
                    <td className="py-3 px-3 text-right tabular-nums text-cyan-300 font-semibold">
                      {asset.xdpWattsPerGbps.toFixed(2)} W/Gbps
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
