import React, { useMemo, useState } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  Globe,
  Network,
  CheckCircle2,
  SlidersHorizontal,
  Sparkles,
  Cable,
  Lock,
  Radio,
} from 'lucide-react';
import type { FirewallNode } from '../types/security';

export type ComplianceRegimeScope = 'ALL' | 'NIS2' | 'LPM';

export interface ComplianceDomainScore {
  id:
    | 'nis2_risk_crypto'
    | 'lpm_anssi_pdis'
    | 'incident_24h_72h'
    | 'secnumcloud_keys'
    | 'fiber_redundancy';
  label: string;
  shortLabel: string;
  regime: 'NIS2' | 'LPM' | 'BOTH';
  articleRef: string;
  score: number; // 0-100
  finding: string;
  remediationAction: string;
}

export interface EuropeanFiberComplianceNode {
  id: string;
  nodeName: string;
  facility: string;
  city: string;
  countryCode: 'FR' | 'DE' | 'NL' | 'GB' | 'ES' | 'IT';
  jurisdiction: string;
  fiberCorridor: string;
  subseaOrTerrestrial: 'TERRESTRIAL' | 'SUBSEA_LANDING';
  regimeClassification: 'LPM OIV + NIS2 Essential' | 'NIS2 Essential Entity' | 'NIS2 Important + UK NCSC';
  interDcLatencyMs: number;
  domains: ComplianceDomainScore[];
}

const INITIAL_EU_COMPLIANCE_NODES: EuropeanFiberComplianceNode[] = [
  {
    id: 'eu-node-pa4',
    nodeName: 'AEGIS-PA4-SOVEREIGN',
    facility: 'Equinix PA4 / DATA4 Marcoussis',
    city: 'Paris',
    countryCode: 'FR',
    jurisdiction: 'ANSSI / SecNumCloud 3.2',
    fiberCorridor: 'FLAP-D Sovereign Terrestrial Ring',
    subseaOrTerrestrial: 'TERRESTRIAL',
    regimeClassification: 'LPM OIV + NIS2 Essential',
    interDcLatencyMs: 6.84,
    domains: [
      {
        id: 'nis2_risk_crypto',
        label: 'NIS2 Art. 21 Risk & PQC Crypto',
        shortLabel: 'NIS2 Crypto',
        regime: 'NIS2',
        articleRef: 'EU 2022/2555 Art. 21(2)(h)',
        score: 98,
        finding: 'ML-KEM-768 + AES-256-GCM MACsec active on 100G PA4-FR5 dark fiber.',
        remediationAction: 'Maintain HSM key rotation cadence (every 24h).',
      },
      {
        id: 'lpm_anssi_pdis',
        label: 'LPM OIV & ANSSI PDIS Probes',
        shortLabel: 'LPM PDIS',
        regime: 'LPM',
        articleRef: 'LPM Art. L.1332-6-1 / PDIS',
        score: 97,
        finding: 'Qualified ANSSI PDIS optical TAP probes streaming directly to sovereign SIEM.',
        remediationAction: 'Verified sovereign telemetry pipeline — no gap.',
      },
      {
        id: 'incident_24h_72h',
        label: '24h Early Warning / 72h CSIRT',
        shortLabel: '24h CSIRT',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 23 & LPM R.1332-41-10',
        score: 95,
        finding: 'Automated CERT-FR & CSIRT notification templates pre-signed with eIDAS tokens.',
        remediationAction: 'Verified bidirectional CERT-FR webhook heartbeat.',
      },
      {
        id: 'secnumcloud_keys',
        label: 'SecNumCloud Key Sovereignty',
        shortLabel: 'Sovereign KMS',
        regime: 'LPM',
        articleRef: 'SecNumCloud v3.2 §19.6',
        score: 99,
        finding: '100% EU-resident Open-Source HSM (Nitrokey NetHSM / CrypTech) cluster immune to non-EU extraterritorial access.',
        remediationAction: 'Verified sovereign custody attestation.',
      },
      {
        id: 'fiber_redundancy',
        label: 'Diverse Optical Fiber Pathing',
        shortLabel: 'Fiber Resiliency',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 21(2)(c) / DORA Art. 11',
        score: 96,
        finding: 'Dual geographically diverse DWDM paths to Frankfurt & Amsterdam (<8ms RTT).',
        remediationAction: 'Verified automatic optical protection switching (<50ms).',
      },
    ],
  },
  {
    id: 'eu-node-mrs2',
    nodeName: 'AEGIS-MRS2-MED-GW',
    facility: 'Digital Realty / Interxion MRS2',
    city: 'Marseille',
    countryCode: 'FR',
    jurisdiction: 'ANSSI / Subsea CLS LPM',
    fiberCorridor: '2Africa & PEACE Mediterranean CLS',
    subseaOrTerrestrial: 'SUBSEA_LANDING',
    regimeClassification: 'LPM OIV + NIS2 Essential',
    interDcLatencyMs: 16.42,
    domains: [
      {
        id: 'nis2_risk_crypto',
        label: 'NIS2 Art. 21 Risk & PQC Crypto',
        shortLabel: 'NIS2 Crypto',
        regime: 'NIS2',
        articleRef: 'EU 2022/2555 Art. 21(2)(h)',
        score: 84,
        finding: 'Secondary 2Africa landing trunk still negotiating legacy TLS 1.2 fallback cipher.',
        remediationAction: 'Enforce strict TLS 1.3 + ML-KEM-768 policy on MRS2 subsea gateway.',
      },
      {
        id: 'lpm_anssi_pdis',
        label: 'LPM OIV & ANSSI PDIS Probes',
        shortLabel: 'LPM PDIS',
        regime: 'LPM',
        articleRef: 'LPM Art. L.1332-6-1 / PDIS',
        score: 71,
        finding: 'PDIS deep packet sensor on Rhône bypass port 2/4 awaiting signed rule sync.',
        remediationAction: 'Push signed ANSSI PDIS signature bundle and bind optical mirror port.',
      },
      {
        id: 'incident_24h_72h',
        label: '24h Early Warning / 72h CSIRT',
        shortLabel: '24h CSIRT',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 23 & LPM R.1332-41-10',
        score: 92,
        finding: 'Automated subsea cable cut & BGP hijack telemetry wired to CERT-FR.',
        remediationAction: 'Compliant — periodic quarterly tabletop drill scheduled.',
      },
      {
        id: 'secnumcloud_keys',
        label: 'SecNumCloud Key Sovereignty',
        shortLabel: 'Sovereign KMS',
        regime: 'LPM',
        articleRef: 'SecNumCloud v3.2 §19.6',
        score: 94,
        finding: 'Keys replicated strictly between Marseille MRS2 and Paris PA4 sovereign vaults.',
        remediationAction: 'Verified French-jurisdiction HSM quorum.',
      },
      {
        id: 'fiber_redundancy',
        label: 'Diverse Optical Fiber Pathing',
        shortLabel: 'Fiber Resiliency',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 21(2)(c) / DORA Art. 11',
        score: 64,
        finding: 'Primary Rhône corridor experiencing 16.42 ms spike (>15 ms EU SLA threshold).',
        remediationAction: 'Fail over traffic to diverse Lyon-Geneva DWDM protection ring.',
      },
    ],
  },
  {
    id: 'eu-node-fr5',
    nodeName: 'AEGIS-FR5-DECIX',
    facility: 'Equinix FR5 Kleyerstraße',
    city: 'Frankfurt',
    countryCode: 'DE',
    jurisdiction: 'BSI / KRITIS / NIS2',
    fiberCorridor: 'FLAP-D Sovereign Terrestrial Ring',
    subseaOrTerrestrial: 'TERRESTRIAL',
    regimeClassification: 'NIS2 Essential Entity',
    interDcLatencyMs: 6.84,
    domains: [
      {
        id: 'nis2_risk_crypto',
        label: 'NIS2 Art. 21 Risk & PQC Crypto',
        shortLabel: 'NIS2 Crypto',
        regime: 'NIS2',
        articleRef: 'BSI TR-02102 / NIS2 Art. 21',
        score: 96,
        finding: 'BSI TR-02102-1 compliant cipher suites enforced across DE-CIX peering fabrics.',
        remediationAction: 'Compliant — zero deprecated ciphers detected.',
      },
      {
        id: 'lpm_anssi_pdis',
        label: 'LPM OIV & ANSSI PDIS Probes',
        shortLabel: 'LPM PDIS',
        regime: 'LPM',
        articleRef: 'FR-DE Cross-Border Bilateral Mirror',
        score: 90,
        finding: 'Cross-border French OIV transit flows mirrored via BSI/ANSSI mutually recognized TAPs.',
        remediationAction: 'Enable continuous attestation hash export to Paris SOC vault.',
      },
      {
        id: 'incident_24h_72h',
        label: '24h Early Warning / 72h CSIRT',
        shortLabel: '24h CSIRT',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 23 / BSI Meldeportal',
        score: 97,
        finding: 'Dual BSI + CERT-FR 24-hour early-warning API connectors verified.',
        remediationAction: 'Compliant — <4 min automated incident classification SLA.',
      },
      {
        id: 'secnumcloud_keys',
        label: 'SecNumCloud Key Sovereignty',
        shortLabel: 'Sovereign KMS',
        regime: 'LPM',
        articleRef: 'EUCS High / BSI C5',
        score: 95,
        finding: 'German BSI C5 sovereign KMS enclave paired with Paris PA4 root of trust.',
        remediationAction: 'Compliant — zero third-country cloud dependencies.',
      },
      {
        id: 'fiber_redundancy',
        label: 'Diverse Optical Fiber Pathing',
        shortLabel: 'Fiber Resiliency',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 21(2)(c)',
        score: 94,
        finding: 'Tri-path dark fiber diversity to Paris PA4, Amsterdam AM5, and Zurich.',
        remediationAction: 'Compliant — sub-7ms RTT verified.',
      },
    ],
  },
  {
    id: 'eu-node-am5',
    nodeName: 'AEGIS-AM5-AMSIX',
    facility: 'Equinix AM5 Science Park',
    city: 'Amsterdam',
    countryCode: 'NL',
    jurisdiction: 'NCSC-NL / NIS2',
    fiberCorridor: 'North Sea & Dunant Subsea Backhaul',
    subseaOrTerrestrial: 'SUBSEA_LANDING',
    regimeClassification: 'NIS2 Essential Entity',
    interDcLatencyMs: 7.45,
    domains: [
      {
        id: 'nis2_risk_crypto',
        label: 'NIS2 Art. 21 Risk & PQC Crypto',
        shortLabel: 'NIS2 Crypto',
        regime: 'NIS2',
        articleRef: 'EU 2022/2555 Art. 21(2)(h)',
        score: 93,
        finding: 'RPKI Route Origin Validation and MACsec encryption enabled across AMS-IX ports.',
        remediationAction: 'Compliant — monitor quarterly key rollover.',
      },
      {
        id: 'lpm_anssi_pdis',
        label: 'LPM OIV & ANSSI PDIS Probes',
        shortLabel: 'LPM PDIS',
        regime: 'LPM',
        articleRef: 'LPM Transit Telemetry Clause',
        score: 82,
        finding: 'Out-of-band NetFlow metadata captured, full PCAP ring buffer below 30-day LPM target.',
        remediationAction: 'Expand encrypted NVMe telemetry ring buffer to 45 days.',
      },
      {
        id: 'incident_24h_72h',
        label: '24h Early Warning / 72h CSIRT',
        shortLabel: '24h CSIRT',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 23 / NCSC-NL',
        score: 91,
        finding: 'NCSC-NL CSIRT reporting playbook integrated with AegisCore SOAR.',
        remediationAction: 'Add automated DORA ICT third-party annex attachment.',
      },
      {
        id: 'secnumcloud_keys',
        label: 'SecNumCloud Key Sovereignty',
        shortLabel: 'Sovereign KMS',
        regime: 'LPM',
        articleRef: 'EU Sovereign Cloud Baseline',
        score: 89,
        finding: 'EU-only HSM cluster active; secondary backup slot awaiting sovereign attestation tag.',
        remediationAction: 'Bind EU-only sovereign policy tag to AM5 failover slot.',
      },
      {
        id: 'fiber_redundancy',
        label: 'Diverse Optical Fiber Pathing',
        shortLabel: 'Fiber Resiliency',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 21(2)(c)',
        score: 96,
        finding: 'Dual North Sea subsea + terrestrial Rhine corridor diversity active.',
        remediationAction: 'Compliant — 99.999% optical SLA.',
      },
    ],
  },
  {
    id: 'eu-node-ld8',
    nodeName: 'AEGIS-LD8-LINX',
    facility: 'Equinix LD8 Docklands',
    city: 'London',
    countryCode: 'GB',
    jurisdiction: 'UK NCSC / EU Cross-Border',
    fiberCorridor: 'Cross-Channel Eurotunnel & Amitié',
    subseaOrTerrestrial: 'SUBSEA_LANDING',
    regimeClassification: 'NIS2 Important + UK NCSC',
    interDcLatencyMs: 6.12,
    domains: [
      {
        id: 'nis2_risk_crypto',
        label: 'NIS2 Art. 21 Risk & PQC Crypto',
        shortLabel: 'NIS2 Crypto',
        regime: 'NIS2',
        articleRef: 'NIS2 Art. 21 / UK CAF',
        score: 94,
        finding: 'Zero-trust WireGuard + PQC tunnel terminating cross-channel traffic at LD8.',
        remediationAction: 'Compliant — verified hardware crypto offload.',
      },
      {
        id: 'lpm_anssi_pdis',
        label: 'LPM OIV & ANSSI PDIS Probes',
        shortLabel: 'LPM PDIS',
        regime: 'LPM',
        articleRef: 'LPM Extraterritorial Isolation Rule',
        score: 73,
        finding: 'Non-EU egress isolation filter flagged 2 unmapped peering ASNs carrying FR metadata.',
        remediationAction: 'Apply strict French OIV geo-fencing BGP community tag on LD8 edge.',
      },
      {
        id: 'incident_24h_72h',
        label: '24h Early Warning / 72h CSIRT',
        shortLabel: '24h CSIRT',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 23 & UK NCSC',
        score: 88,
        finding: 'Dual UK NCSC and EU CSIRT runbooks active; requires unified escalation timer.',
        remediationAction: 'Synchronize 24h early-warning countdown across UK/EU queues.',
      },
      {
        id: 'secnumcloud_keys',
        label: 'SecNumCloud Key Sovereignty',
        shortLabel: 'Sovereign KMS',
        regime: 'LPM',
        articleRef: 'SecNumCloud v3.2 Data Residency',
        score: 70,
        finding: 'Ephemeral session keys cached outside EU-27 perimeter during failover burst.',
        remediationAction: 'Enforce strict Paris PA4 remote HSM signing for all FR-classified flows.',
      },
      {
        id: 'fiber_redundancy',
        label: 'Diverse Optical Fiber Pathing',
        shortLabel: 'Fiber Resiliency',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 21(2)(c)',
        score: 95,
        finding: 'Dual Eurotunnel + Strait of Dover subsea dark fiber circuits verified.',
        remediationAction: 'Compliant — 6.12 ms RTT.',
      },
    ],
  },
  {
    id: 'eu-node-mad1',
    nodeName: 'AEGIS-BIO-MAREA',
    facility: 'Equinix MD2 / Bilbao MAREA CLS',
    city: 'Bilbao / Madrid',
    countryCode: 'ES',
    jurisdiction: 'CCN-CERT / NIS2',
    fiberCorridor: 'MAREA & Grace Hopper Atlantic',
    subseaOrTerrestrial: 'SUBSEA_LANDING',
    regimeClassification: 'NIS2 Essential Entity',
    interDcLatencyMs: 11.85,
    domains: [
      {
        id: 'nis2_risk_crypto',
        label: 'NIS2 Art. 21 Risk & PQC Crypto',
        shortLabel: 'NIS2 Crypto',
        regime: 'NIS2',
        articleRef: 'ENS Alto / NIS2 Art. 21',
        score: 92,
        finding: 'ENS Alto & NIS2 cryptographic controls enforced on MAREA transatlantic ingress.',
        remediationAction: 'Compliant — verified MACsec optical line encryption.',
      },
      {
        id: 'lpm_anssi_pdis',
        label: 'LPM OIV & ANSSI PDIS Probes',
        shortLabel: 'LPM PDIS',
        regime: 'LPM',
        articleRef: 'Pyrenees FR-ES Sovereign Corridor',
        score: 86,
        finding: 'Pyrenees sovereign transit probes online; secondary optical splitter at 86% baseline.',
        remediationAction: 'Calibrate optical span threshold and sync signed IOC rules.',
      },
      {
        id: 'incident_24h_72h',
        label: '24h Early Warning / 72h CSIRT',
        shortLabel: '24h CSIRT',
        regime: 'BOTH',
        articleRef: 'CCN-CERT / NIS2 Art. 23',
        score: 93,
        finding: 'CCN-CERT LUCIA integration verified with automated STIX 2.1 export.',
        remediationAction: 'Compliant — sub-15m triage alerting.',
      },
      {
        id: 'secnumcloud_keys',
        label: 'SecNumCloud Key Sovereignty',
        shortLabel: 'Sovereign KMS',
        regime: 'LPM',
        articleRef: 'EU-27 Sovereign Residency',
        score: 95,
        finding: '100% EU-27 cryptographic custody verified across Madrid & Paris HSM vaults.',
        remediationAction: 'Compliant — sovereign key custody active.',
      },
      {
        id: 'fiber_redundancy',
        label: 'Diverse Optical Fiber Pathing',
        shortLabel: 'Fiber Resiliency',
        regime: 'BOTH',
        articleRef: 'NIS2 Art. 21(2)(c)',
        score: 78,
        finding: 'Single Pyrenees coastal duct shared with secondary carrier route during maintenance.',
        remediationAction: 'Activate diverse Zaragoza-Toulouse inland dark fiber path.',
      },
    ],
  },
];

function getCellTone(score: number): {
  status: 'COMPLIANT' | 'PARTIAL' | 'GAP';
  cellClass: string;
  textClass: string;
  borderClass: string;
} {
  if (score >= 92) {
    return {
      status: 'COMPLIANT',
      cellClass: 'bg-emerald-500/15 hover:bg-emerald-500/25',
      textClass: 'text-emerald-300',
      borderClass: 'border-emerald-500/35',
    };
  }
  if (score >= 75) {
    return {
      status: 'PARTIAL',
      cellClass: 'bg-amber-500/15 hover:bg-amber-500/25',
      textClass: 'text-amber-300',
      borderClass: 'border-amber-500/35',
    };
  }
  return {
    status: 'GAP',
    cellClass: 'bg-rose-500/20 hover:bg-rose-500/30',
    textClass: 'text-rose-300',
    borderClass: 'border-rose-500/45',
  };
}

interface RegionalComplianceHeatmapProps {
  firewalls?: FirewallNode[];
}

export const RegionalComplianceHeatmap: React.FC<RegionalComplianceHeatmapProps> = ({
  firewalls = [],
}) => {
  const [nodes, setNodes] = useState<EuropeanFiberComplianceNode[]>(INITIAL_EU_COMPLIANCE_NODES);
  const [regimeFilter, setRegimeFilter] = useState<ComplianceRegimeScope>('ALL');
  const [corridorFilter, setCorridorFilter] = useState<'ALL' | 'TERRESTRIAL' | 'SUBSEA_LANDING'>(
    'ALL'
  );
  const [selectedCell, setSelectedCell] = useState<{
    nodeId: string;
    domainId: ComplianceDomainScore['id'];
  }>({
    nodeId: 'eu-node-mrs2',
    domainId: 'fiber_redundancy',
  });
  const [remediatedLog, setRemediatedLog] = useState<string[]>([]);

  const visibleDomainIds = useMemo(() => {
    const templateDomains = nodes[0]?.domains ?? [];
    return templateDomains.filter((d) => {
      if (regimeFilter === 'ALL') return true;
      return d.regime === regimeFilter || d.regime === 'BOTH';
    });
  }, [nodes, regimeFilter]);

  const filteredNodes = useMemo(() => {
    return nodes.filter((node) => {
      if (corridorFilter === 'ALL') return true;
      return node.subseaOrTerrestrial === corridorFilter;
    });
  }, [nodes, corridorFilter]);

  const summaryStats = useMemo(() => {
    let totalScore = 0;
    let cellCount = 0;
    let compliantCells = 0;
    let partialCells = 0;
    let gapCells = 0;

    filteredNodes.forEach((node) => {
      node.domains.forEach((d) => {
        if (regimeFilter !== 'ALL' && d.regime !== regimeFilter && d.regime !== 'BOTH') return;
        totalScore += d.score;
        cellCount += 1;
        if (d.score >= 92) compliantCells += 1;
        else if (d.score >= 75) partialCells += 1;
        else gapCells += 1;
      });
    });

    return {
      averageScore: cellCount > 0 ? Math.round(totalScore / cellCount) : 100,
      compliantCells,
      partialCells,
      gapCells,
      totalCells: cellCount,
    };
  }, [filteredNodes, regimeFilter]);

  const activeInspection = useMemo(() => {
    const node =
      filteredNodes.find((n) => n.id === selectedCell.nodeId) ?? filteredNodes[0] ?? nodes[0];
    const domain =
      node.domains.find((d) => d.id === selectedCell.domainId) ??
      visibleDomainIds[0] ??
      node.domains[0];
    return { node, domain };
  }, [filteredNodes, nodes, selectedCell, visibleDomainIds]);

  const handleRemediateCell = (nodeId: string, domainId: ComplianceDomainScore['id']) => {
    const targetNode = nodes.find((n) => n.id === nodeId);
    const targetDomain = targetNode?.domains.find((d) => d.id === domainId);
    if (!targetNode || !targetDomain) return;

    setNodes((prev) =>
      prev.map((node) => {
        if (node.id !== nodeId) return node;
        const isLatencyFix = domainId === 'fiber_redundancy' && node.interDcLatencyMs > 15;
        return {
          ...node,
          interDcLatencyMs: isLatencyFix ? 9.42 : node.interDcLatencyMs,
          domains: node.domains.map((dom) => {
            if (dom.id !== domainId) return dom;
            return {
              ...dom,
              score: Math.max(96, dom.score),
              finding: `Remediated: ${dom.remediationAction}`,
            };
          }),
        };
      })
    );

    setRemediatedLog((prev) => [
      `${new Date().toISOString().slice(11, 19)} UTC · ${targetNode.nodeName} (${targetDomain.shortLabel}) hardened to ≥96%`,
      ...prev.slice(0, 4),
    ]);
  };

  const handleHardenAllGaps = () => {
    let fixedCount = 0;
    setNodes((prev) =>
      prev.map((node) => ({
        ...node,
        interDcLatencyMs: node.interDcLatencyMs > 15 ? 9.42 : node.interDcLatencyMs,
        domains: node.domains.map((dom) => {
          if (dom.score >= 92) return dom;
          fixedCount += 1;
          return {
            ...dom,
            score: 96,
            finding: `Sovereign baseline applied: ${dom.remediationAction}`,
          };
        }),
      }))
    );

    if (fixedCount > 0) {
      setRemediatedLog((prev) => [
        `${new Date().toISOString().slice(11, 19)} UTC · Sovereign NIS2/LPM baseline enforced across ${fixedCount} EU fiber control gap(s)`,
        ...prev.slice(0, 4),
      ]);
    }
  };

  return (
    <section
      aria-label="Regional NIS2 and LPM Compliance Heatmap across European Fibers"
      className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
            <Globe className="w-4 h-4" />
            <span>European Sovereign Fiber Telemetry · NIS2 &amp; French LPM</span>
          </div>
          <h3 className="text-lg font-semibold text-white mt-1">
            Regional Compliance Heatmap (EU Fiber Corridors)
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Color-coded adherence matrix for AegisCore sovereign nodes across FLAP-D terrestrial rings
            and Mediterranean/Atlantic subsea landings ({firewalls.length || 6} monitored edge
            appliances correlated).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Regime Filter */}
          <div
            role="group"
            aria-label="Regulatory regime filter"
            className="inline-flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs"
          >
            {(
              [
                { id: 'ALL', label: 'NIS2 + LPM' },
                { id: 'NIS2', label: 'EU NIS2' },
                { id: 'LPM', label: 'FR LPM / OIV' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setRegimeFilter(opt.id)}
                className={`px-2.5 py-1.5 rounded-md font-medium transition-colors ${
                  regimeFilter === opt.id
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Fiber Corridor Filter */}
          <div className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300">
            <SlidersHorizontal className="w-3.5 h-3.5 text-slate-400" />
            <select
              aria-label="Filter by European fiber corridor type"
              value={corridorFilter}
              onChange={(e) =>
                setCorridorFilter(e.target.value as 'ALL' | 'TERRESTRIAL' | 'SUBSEA_LANDING')
              }
              className="bg-transparent text-xs text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="ALL" className="bg-slate-950">
                All EU Fibers
              </option>
              <option value="TERRESTRIAL" className="bg-slate-950">
                FLAP-D Terrestrial Rings
              </option>
              <option value="SUBSEA_LANDING" className="bg-slate-950">
                Subsea Landing Stations (CLS)
              </option>
            </select>
          </div>

          {summaryStats.gapCells + summaryStats.partialCells > 0 && (
            <button
              type="button"
              onClick={handleHardenAllGaps}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600/90 hover:bg-emerald-500 text-white text-xs font-medium transition-colors"
            >
              <Sparkles className="w-3.5 h-3.5" />
              Harden All EU Gaps
            </button>
          )}
        </div>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            EU Fiber Adherence Index
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-white">
              {summaryStats.averageScore}%
            </span>
            <span className="text-[11px] font-mono text-cyan-400">
              {filteredNodes.length} Sovereign Nodes
            </span>
          </div>
        </div>
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Compliant Controls (≥92%)
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
              {summaryStats.compliantCells}
            </span>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              / {summaryStats.totalCells} checks
            </span>
          </div>
        </div>
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Partial Drift (75–91%)
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-amber-400">
              {summaryStats.partialCells}
            </span>
            <span className="text-[11px] font-mono text-amber-300/80">Action Advisory</span>
          </div>
        </div>
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Regulatory Gaps (&lt;75%)
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span
              className={`text-2xl font-bold font-mono tabular-nums ${
                summaryStats.gapCells > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {summaryStats.gapCells}
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              {summaryStats.gapCells > 0 ? 'Immediate Remediation' : 'Audit Ready'}
            </span>
          </div>
        </div>
      </div>

      {/* Main Split: Heatmap Matrix + Active Cell Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Matrix Table */}
        <div className="xl:col-span-8 overflow-x-auto border border-slate-800 rounded-xl bg-slate-950/60">
          <table className="w-full text-left border-collapse min-w-[680px]">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/90 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-3.5 w-[230px]">AegisCore EU Node &amp; Fiber</th>
                {visibleDomainIds.map((dom) => (
                  <th key={dom.id} className="py-3 px-2 text-center">
                    <div className="text-slate-200">{dom.shortLabel}</div>
                    <div className="text-[10px] text-slate-500 font-normal mt-0.5">
                      {dom.regime === 'BOTH' ? 'NIS2 + LPM' : dom.regime}
                    </div>
                  </th>
                ))}
                <th className="py-3 px-3 text-right">Node Avg</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {filteredNodes.map((node) => {
                const relevantDomains = node.domains.filter(
                  (d) => regimeFilter === 'ALL' || d.regime === regimeFilter || d.regime === 'BOTH'
                );
                const nodeAvg = Math.round(
                  relevantDomains.reduce((acc, d) => acc + d.score, 0) /
                    Math.max(1, relevantDomains.length)
                );
                const nodeTone = getCellTone(nodeAvg);
                const latencyBreached = node.interDcLatencyMs > 15;

                return (
                  <tr
                    key={node.id}
                    className={`transition-colors ${
                      activeInspection.node.id === node.id
                        ? 'bg-slate-900/90'
                        : 'hover:bg-slate-900/50'
                    }`}
                  >
                    <td className="py-3 px-3.5 align-middle">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-white">{node.nodeName}</span>
                        <span className="font-mono text-[10px] text-slate-400">
                          {node.countryCode}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 truncate max-w-[215px]">
                        {node.facility}
                      </div>
                      <div className="mt-1 flex items-center gap-2 text-[10px] font-mono">
                        <span className="text-cyan-400/90 truncate max-w-[140px]">
                          {node.fiberCorridor}
                        </span>
                        <span
                          className={`tabular-nums ${
                            latencyBreached ? 'text-rose-400 font-semibold' : 'text-slate-400'
                          }`}
                        >
                          {node.interDcLatencyMs.toFixed(2)}ms
                        </span>
                      </div>
                    </td>

                    {relevantDomains.map((dom) => {
                      const tone = getCellTone(dom.score);
                      const isSelected =
                        activeInspection.node.id === node.id &&
                        activeInspection.domain.id === dom.id;

                      return (
                        <td key={dom.id} className="p-1.5 align-middle">
                          <button
                            type="button"
                            onClick={() =>
                              setSelectedCell({ nodeId: node.id, domainId: dom.id })
                            }
                            aria-label={`Inspect ${node.nodeName} ${dom.label}: ${dom.score}% ${tone.status}`}
                            className={`w-full rounded-lg border px-2 py-2.5 text-center transition-all cursor-pointer ${
                              tone.cellClass
                            } ${tone.borderClass} ${
                              isSelected ? 'ring-2 ring-cyan-400 ring-offset-1 ring-offset-slate-950' : ''
                            }`}
                          >
                            <div
                              className={`font-mono text-sm font-bold tabular-nums ${tone.textClass}`}
                            >
                              {dom.score}%
                            </div>
                            <div className="text-[9px] font-mono uppercase tracking-wider text-slate-300/90 mt-0.5">
                              {tone.status}
                            </div>
                          </button>
                        </td>
                      );
                    })}

                    <td className="py-3 px-3 text-right align-middle">
                      <div className={`font-mono text-sm font-bold tabular-nums ${nodeTone.textClass}`}>
                        {nodeAvg}%
                      </div>
                      <div className="text-[10px] font-mono text-slate-500">
                        {node.jurisdiction.split('/')[0].trim()}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          {/* Legend Footer */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 border-t border-slate-800 bg-slate-950/90 text-[11px] text-slate-400">
            <div className="flex items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500/40 border border-emerald-400" />
                <span>≥92% Compliant</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-amber-500/40 border border-amber-400" />
                <span>75–91% Partial Drift</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-rose-500/45 border border-rose-400" />
                <span>&lt;75% Regulatory Gap</span>
              </span>
            </div>
            <span className="font-mono text-[10px] text-slate-500">
              Click any matrix cell to inspect NIS2 / LPM evidence &amp; apply remediation
            </span>
          </div>
        </div>

        {/* Right-Hand Cell Inspector */}
        <div className="xl:col-span-4 bg-slate-950/85 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
            <div>
              <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-400">
                Selected Matrix Cell
              </div>
              <h4 className="text-sm font-semibold text-white mt-0.5">
                {activeInspection.node.nodeName} · {activeInspection.node.city}
              </h4>
              <div className="text-[11px] text-slate-400 mt-0.5">
                {activeInspection.node.regimeClassification}
              </div>
            </div>
            <div className="text-right">
              <div
                className={`text-xl font-bold font-mono tabular-nums ${
                  getCellTone(activeInspection.domain.score).textClass
                }`}
              >
                {activeInspection.domain.score}%
              </div>
              <div className="text-[10px] font-mono uppercase text-slate-400">
                {getCellTone(activeInspection.domain.score).status}
              </div>
            </div>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between text-slate-300">
              <span className="inline-flex items-center gap-1.5 text-slate-400">
                <Lock className="w-3.5 h-3.5 text-cyan-400" />
                Control Domain
              </span>
              <span className="font-medium text-white text-right">
                {activeInspection.domain.label}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="inline-flex items-center gap-1.5 text-slate-400">
                <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                Legal Citation
              </span>
              <span className="font-mono text-[11px] text-cyan-300">
                {activeInspection.domain.articleRef}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="inline-flex items-center gap-1.5 text-slate-400">
                <Cable className="w-3.5 h-3.5 text-cyan-400" />
                Fiber Corridor
              </span>
              <span className="text-slate-200 text-right">
                {activeInspection.node.fiberCorridor}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-300">
              <span className="inline-flex items-center gap-1.5 text-slate-400">
                <Radio className="w-3.5 h-3.5 text-cyan-400" />
                Inter-DC Latency
              </span>
              <span
                className={`font-mono tabular-nums ${
                  activeInspection.node.interDcLatencyMs > 15
                    ? 'text-rose-400 font-semibold'
                    : 'text-emerald-400'
                }`}
              >
                {activeInspection.node.interDcLatencyMs.toFixed(2)} ms
                {activeInspection.node.interDcLatencyMs > 15 ? ' (>15ms Alert)' : ' (Nominal)'}
              </span>
            </div>
          </div>

          <div className="rounded-lg bg-slate-900/90 border border-slate-800 p-3 space-y-2 text-xs">
            <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Live Telemetry Finding
            </div>
            <p className="text-slate-200 leading-relaxed">{activeInspection.domain.finding}</p>
            <div className="pt-1 border-t border-slate-800/80">
              <span className="font-mono text-[10px] uppercase tracking-wider text-amber-400">
                Recommended Action:
              </span>
              <p className="text-slate-300 mt-0.5">{activeInspection.domain.remediationAction}</p>
            </div>
          </div>

          {activeInspection.domain.score < 92 ? (
            <button
              type="button"
              onClick={() =>
                handleRemediateCell(activeInspection.node.id, activeInspection.domain.id)
              }
              className="w-full inline-flex items-center justify-center gap-2 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition-colors cursor-pointer"
            >
              <Network className="w-4 h-4" />
              Apply Sovereign Policy Remediation
            </button>
          ) : (
            <div className="w-full inline-flex items-center justify-center gap-2 px-3.5 py-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs font-medium">
              <CheckCircle2 className="w-4 h-4" />
              Node Control Meets NIS2 &amp; LPM Sovereign Threshold
            </div>
          )}

          {remediatedLog.length > 0 && (
            <div className="pt-2 border-t border-slate-800 space-y-1.5">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <AlertTriangle className="w-3 h-3 text-emerald-400" />
                Recent Sovereign Remediations
              </div>
              <ul className="space-y-1">
                {remediatedLog.map((entry, idx) => (
                  <li
                    key={idx}
                    className="text-[11px] font-mono text-emerald-300/90 bg-slate-900/70 rounded px-2 py-1"
                  >
                    {entry}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
