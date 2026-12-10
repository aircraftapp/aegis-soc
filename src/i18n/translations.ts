import React, { createContext, useContext, useState, useEffect } from 'react';

export type LanguageCode = 'en' | 'fr' | 'de' | 'es' | 'ja';

export interface LanguageOption {
  code: LanguageCode;
  label: string;
  nativeName: string;
}

export const SUPPORTED_LANGUAGES: LanguageOption[] = [
  { code: 'en', label: 'EN', nativeName: 'English' },
  { code: 'fr', label: 'FR', nativeName: 'Français' },
  { code: 'de', label: 'DE', nativeName: 'Deutsch' },
  { code: 'es', label: 'ES', nativeName: 'Español' },
  { code: 'ja', label: 'JA', nativeName: '日本語' },
];

export interface TranslationDictionary {
  nav: {
    architecture: string;
    pqcCompliance: string;
    greenDc: string;
    research: string;
    investorsBilling: string;
    openConsole: string;
    website: string;
    exportReport: string;
    threatSweep: string;
  };
  landingNav: {
    cyberDefense: string;
    quantumCompliance: string;
    infraAssurance: string;
    cloudPartners: string;
    investorsLicensing: string;
    inspectHardwareAudit: string;
    qkdFlowMatrix: string;
  };
  consoleNav: {
    groups: {
      operations: string;
      architectureZtna: string;
      defenseFleet: string;
      aiAutomation: string;
      governanceInvestors: string;
    };
    tabs: {
      overview: string;
      military_defense: string;
      cti_maps: string;
      infra_status: string;
      threat_intel: string;
      dark_web_intel: string;
      zero_day_intel: string;
      architecture: string;
      topology: string;
      ztna: string;
      file_gateway: string;
      pqc_readiness: string;
      firewalls: string;
      edr: string;
      telemetry_matrix: string;
      discovery: string;
      lifecycle: string;
      hardware_audit: string;
      predictive: string;
      soar: string;
      red_team: string;
      sandbox: string;
      training: string;
      dora_compliance: string;
      nis2_recyf: string;
      siem_hub: string;
      telecom_carrier: string;
      legal_vault: string;
      chain_of_custody: string;
      six_sigma_qc: string;
      crisis_sectors: string;
      health: string;
      green_dc: string;
      knowledge: string;
      oss_sbom: string;
      billing: string;
    };
    actions: {
      ruleSynthesizer: string;
      cloudSync: string;
      synced: string;
      signOut: string;
      collapseSidebar: string;
      expandSidebar: string;
      analyzing: string;
      language: string;
      openMenu: string;
      closeMenu: string;
    };
    search: {
      placeholder: string;
      shortPlaceholder: string;
      all: string;
      devices: string;
      incidents: string;
      sections: string;
      noResults: string;
      quickJump: string;
      deviceKindFirewall: string;
      deviceKindSensor: string;
      deviceKindAsset: string;
      incidentKindActive: string;
      incidentKindPlaybook: string;
      incidentKindAlert: string;
      sectionKindTool: string;
      navigateHint: string;
    };
    breadcrumb: {
      ariaLabel: string;
      backTo: string;
      previousView: string;
      deepLinkContext: string;
    };
  };
  hero: {
    kicker: string;
    headline: string;
    subheadline: string;
    primaryCta: string;
    secondaryCta: string;
    imageCaptionTitle: string;
    imageCaptionBody: string;
  };
  sections: {
    microsegKicker: string;
    microsegTitle: string;
    pqcKicker: string;
    pqcTitle: string;
    complianceTitle: string;
    greenDcKicker: string;
    greenDcTitle: string;
    edrKicker: string;
    edrTitle: string;
    researchKicker: string;
    researchTitle: string;
    investorsKicker: string;
    investorsTitle: string;
    contactKicker: string;
    contactTitle: string;
  };
  dora: {
    cardTitle: string;
    cardSubtitle: string;
    compositeLabel: string;
    uptimePillar: string;
    recoveryPillar: string;
    testingPillar: string;
    exportButton: string;
    exporting: string;
    exportedNotice: string;
  };
  greenDc: {
    title: string;
    subtitle: string;
    totalPower: string;
    avgPue: string;
    coolingOverhead: string;
    carbonFootprint: string;
    xdpEfficiency: string;
    exportBtn: string;
  };
  kpi: {
    title: string;
    subtitle: string;
  };
  knowledge: {
    title: string;
    subtitle: string;
    tabWhitePapers: string;
    tabBlog: string;
    tabGlossary: string;
    tabAcademic: string;
    readArticle: string;
    downloadPaper: string;
    copyCitation: string;
  };
  billing: {
    title: string;
    subtitle: string;
    investorsHeading: string;
    customersHeading: string;
    checkoutHeading: string;
    submitOrder: string;
    verifyingOrder: string;
  };
  telemetryDrawer: {
    streamTitle: string;
    pause: string;
    resume: string;
    densityLabel: string;
    densityChartTitle: string;
    gpuOffloadActive: string;
    cpuFallback: string;
    expand: string;
    collapse: string;
    gpuCardTitle: string;
    switchToGpu: string;
    gpuActive: string;
  };
  globalThreatIntel: {
    kicker: string;
    heading: string;
    syncFeed: string;
    syncing: string;
    openFeed: string;
    fleetImpact: string;
    remediationPlan: string;
    hideRemediation: string;
    stageVirtualPatch: string;
    virtualPatchStaged: string;
    gpuUseCasesTitle: string;
    runContainment: string;
  };
  gpuOps: {
    profilerTabLabel: string;
    profilerKicker: string;
    profilerHeading: string;
    startStressTest: string;
    rerunStressTest: string;
    stopStressTest: string;
    reset: string;
    exportJson: string;
    prioritySectionTitle: string;
    fairShareQueue: string;
    blackOpsPriority: string;
    pinAllCritical: string;
    unpinAll: string;
    monitorKicker: string;
    monitorHeading: string;
    simulateBlackOpsSurge: string;
    triggerThreatSweep: string;
    coolingBoostOn: string;
    coolingBoostOff: string;
    liveStream: string;
    paused: string;
    latencyChartTitle: string;
    loadChartTitle: string;
    thermalHistoryTitle: string;
    thermalHeatmapTitle: string;
    thermalLogTitle: string;
    perGpuTelemetryTitle: string;
  };
  incidentControls: {
    copyToClipboard: string;
    copyAll: string;
    copied: string;
    severityLevelLabel: string;
    severityAll: string;
    severityHighOnly: string;
    severityCriticalOnly: string;
    severityMediumLow: string;
    resetFilters: string;
  };
  predictiveOps: {
    exportSnapshot: string;
    exportingSnapshot: string;
    snapshotExportedPrefix: string;
    recalculateForecast: string;
    recalculating: string;
    regionalHeatmapKicker: string;
    regionalHeatmapTitle: string;
    regionalHeatmapSubtitle: string;
    allSeverities: string;
    highCriticalOnly: string;
    activePhaseLegend: string;
    projectedPhaseLegend: string;
    geoOverlayTitle: string;
    selectedCellLabel: string;
    sourceIpsLabel: string;
    mitreTechniquesLabel: string;
    intensityLabel: string;
    correlatedEventsLabel: string;
    noCellEvents: string;
  };
}

export const TRANSLATIONS: Record<LanguageCode, TranslationDictionary> = {
  en: {
    nav: {
      architecture: 'Architecture',
      pqcCompliance: 'PQC & Compliance',
      greenDc: 'Green DC',
      research: 'Research',
      investorsBilling: 'Investors',
      openConsole: 'Open SOC Console',
      website: 'Website',
      exportReport: 'Export Report',
      threatSweep: 'Threat Sweep',
    },
    landingNav: {
      cyberDefense: 'Cyber Defense',
      quantumCompliance: 'Quantum & Compliance',
      infraAssurance: 'Infrastructure Assurance',
      cloudPartners: 'Cloud & Partners',
      investorsLicensing: 'Investors & Licensing',
      inspectHardwareAudit: 'Inspect Hardware Audit',
      qkdFlowMatrix: 'QKD & Flow Matrix',
    },
    consoleNav: {
      groups: {
        operations: 'Operations & Maps',
        architectureZtna: 'Architecture & ZTNA',
        defenseFleet: 'Fleet & Perimeter',
        aiAutomation: 'AI & Automation',
        governanceInvestors: 'Compliance, ESG & IR',
      },
      tabs: {
        overview: 'SOC Overview',
        military_defense: 'Military Defense & OpenStack',
        cti_maps: 'CTI Threat Maps',
        infra_status: 'Infra Status (Sat/Fiber)',
        threat_intel: 'Threat Intel Feed',
        dark_web_intel: 'Dark Web Threat Intel',
        zero_day_intel: 'Zero-Day Intel (KEV/CVE)',
        architecture: 'System Architecture',
        topology: 'Network Topology',
        ztna: 'Zero Trust (ZTNA)',
        file_gateway: 'OT/IT PQC Gateway',
        pqc_readiness: 'PQC Readiness (SP 800-227)',
        firewalls: 'Multi-OS Firewalls',
        edr: 'EDR / XDR Sensors',
        telemetry_matrix: 'Surface Matrix',
        discovery: 'Network Discovery',
        lifecycle: 'Asset Lifecycle',
        hardware_audit: 'Hardware & SBOM Audit',
        predictive: 'Predictive AI',
        soar: 'AI SOAR Playbooks',
        red_team: 'Red Team Ops',
        sandbox: 'Virtual Sandbox',
        training: 'Model Training',
        dora_compliance: 'DORA CISO Dashboard',
        nis2_recyf: 'NIS2 & RéCyF SI Hub',
        siem_hub: 'SIEM Hub (Splunk · QRadar · OSS)',
        telecom_carrier: 'Telecom Carrier SOC (5G · LI)',
        legal_vault: 'Legal Evidence Vault',
        chain_of_custody: 'Chain of Custody',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Critical Crisis & SQL PITR',
        health: 'System Health & DORA',
        green_dc: 'Green Data Center',
        knowledge: 'Research & Glossary',
        oss_sbom: 'OSS Stack (BSD·MIT·Apache)',
        billing: 'Investors & Licensing',
      },
      actions: {
        ruleSynthesizer: 'Rule Synthesizer',
        cloudSync: 'Cloud Sync',
        synced: 'Synced',
        signOut: 'Sign Out',
        collapseSidebar: 'Collapse sidebar',
        expandSidebar: 'Expand sidebar',
        analyzing: 'Analyzing...',
        language: 'Language',
        openMenu: 'Open navigation',
        closeMenu: 'Close navigation',
      },
      search: {
        placeholder: 'Search devices, incidents, or sections...',
        shortPlaceholder: 'Search SOC...',
        all: 'All',
        devices: 'Devices',
        incidents: 'Incidents',
        sections: 'Sections',
        noResults: 'No matching devices, incidents, or sections.',
        quickJump: 'Quick Jump',
        deviceKindFirewall: 'Firewall',
        deviceKindSensor: 'EDR Sensor',
        deviceKindAsset: 'Lifecycle Asset',
        incidentKindActive: 'Active Incident',
        incidentKindPlaybook: 'SOAR Playbook',
        incidentKindAlert: 'Telemetry Event',
        sectionKindTool: 'Utility',
        navigateHint: 'Enter to jump · Esc to close',
      },
      breadcrumb: {
        ariaLabel: 'Workspace navigation breadcrumb',
        backTo: 'Back to',
        previousView: 'Return to',
        deepLinkContext: 'Selected',
      },
    },
    hero: {
      kicker: 'Sovereign Defense Architecture · LPM OIV & SecNumCloud 3.2 · NIST FIPS 203/204 & ETSI QKD 014',
      headline: 'Military-Grade Cyber Defense for Sovereign & Critical Infrastructure',
      subheadline:
        'AegisCore delivers hardened command-and-control security for defense enclaves, sovereign datacenters, subsea fiber corridors, energy grids, and regulated operators. Unify multi-OS firewalls, ZTNA micro-segmentation, TPM 2.0 rack hardware & bulk OOB firmware audits, ETSI GS QKD 014 optical key links, and post-quantum encrypted trunks in one European control plane.',
      primaryCta: 'Open Live Command Console',
      secondaryCta: 'Read White Papers & Glossary',
      imageCaptionTitle: 'Sovereign Command Plane · Zero-Trust Across All 4 Infrastructure Domains',
      imageCaptionBody:
        'Enterprise IT Campus, Liquid-Cooled Spine-Leaf Datacenters (PUE 1.14), Industrial DMZ, and Purdue L0–L3 OT/ICS cells.',
    },
    sections: {
      microsegKicker: '4-Domain Zero-Trust Microsegmentation',
      microsegTitle: 'No blind spots between Corporate IT, Sovereign Datacenters, and Industrial OT/ICS.',
      pqcKicker: 'Post-Quantum Data Security (NIST FIPS 203 / 204 / 205)',
      pqcTitle: 'Defense against Harvest-Now, Decrypt-Later adversaries across transit, storage, and archives.',
      complianceTitle: 'Native technical controls mapped to NIST, NIS2, ANSSI, PCI-DSS v4.0.1 & DORA',
      greenDcKicker: 'Green Data Center Engineering · ISO/IEC 30134 & EU EED 2023/1791',
      greenDcTitle: 'Security architecture engineered to cut datacenter energy, cooling overhead, and Scope 3 hardware waste.',
      edrKicker: 'Kernel EDR & Multi-OS Firewall Orchestration',
      edrTitle: 'Sub-2ms memory forensics coupled directly to perimeter containment and DORA resilience testing.',
      researchKicker: 'White Papers, Engineering Blog, Glossary & Academic Sources',
      researchTitle: 'Peer-reviewed cryptographic engineering, regulatory analyses, and full ISBN academic bibliography.',
      investorsKicker: 'Pre-Seed MVP Pitch · Founding Design Partners & Seed Investors',
      investorsTitle: 'Pre-seed sovereign cybersecurity startup — 0 production clients and 0 external investors yet. Built as a live MVP for technical diligence.',
      contactKicker: 'Technical Evaluation',
      contactTitle: 'Schedule a PQC, DORA compliance, and microsegmentation architecture review.',
    },
    dora: {
      cardTitle: 'DORA Incident Readiness Scorecard (EU 2022/2554)',
      cardSubtitle: 'Aggregating real-time fleet uptime, automated SOAR recovery metrics, and periodic Chapter IV resilience testing into an audit-ready package.',
      compositeLabel: 'Composite Readiness',
      uptimePillar: 'Ch. II — Fleet Uptime & ICT Risk',
      recoveryPillar: 'Ch. III — Automated Recovery (RTO/RPO)',
      testingPillar: 'Ch. IV — Periodic TLPT & Sandbox Testing',
      exportButton: 'Export Audit-Ready DORA Report',
      exporting: 'Signing Report...',
      exportedNotice: 'Signed DORA Art. 5–27 attestation downloaded with SLH-DSA-256f seal.',
    },
    greenDc: {
      title: 'Green Data Center Energy & Carbon Efficiency Dashboard',
      subtitle: 'Per-asset PUE, cooling overhead, carbon footprint, and D3 power consumption trends aligned to ISO/IEC 30134 & EU EED 2023/1791.',
      totalPower: 'Total Facility Draw',
      avgPue: 'Weighted Fleet PUE',
      coolingOverhead: 'Cooling Overhead',
      carbonFootprint: 'Daily Scope 2 Carbon',
      xdpEfficiency: 'eBPF XDP Power Ratio',
      exportBtn: 'Export ISO 30134 Telemetry JSON',
    },
    kpi: {
      title: 'Enterprise Cybersecurity KPI & KRI Governance Matrix',
      subtitle: 'Operational detection, remediation, cryptography, and resilience metrics tracked continuously across IT, Datacenters, and OT/ICS.',
    },
    knowledge: {
      title: 'Research Library: White Papers, Blog, Glossary & Academic Bibliography',
      subtitle: 'Technical publications, engineering articles, operational security definitions, and peer-reviewed books with verified ISBN-13 citations.',
      tabWhitePapers: 'White Papers',
      tabBlog: 'Engineering Blog',
      tabGlossary: 'Glossary of Terms',
      tabAcademic: 'Sources & ISBNs',
      readArticle: 'Read Full Publication',
      downloadPaper: 'Download Brief (.md)',
      copyCitation: 'Copy Citation',
    },
    billing: {
      title: 'Enterprise Licensing, Payment Settlement & Investor Relations',
      subtitle: 'Interactive MVP licensing calculator (SEPA Instant, SWIFT Wire, Tokenized PCI SAQ-A), target design-partner pilot blueprints (0 production clients yet), and independent pre-seed status (0 external investors).',
      investorsHeading: 'Pre-Seed Capitalization & Investor Pitch (0 External Investors)',
      customersHeading: 'Target MVP Design-Partner Profiles (0 Production Clients Yet)',
      checkoutHeading: 'Enterprise Subscription & Payment Settlement',
      submitOrder: 'Issue Verified Order & Receipt',
      verifyingOrder: 'Verifying Order...',
    },
    telemetryDrawer: {
      streamTitle: 'Real-Time Kernel & Flow Stream',
      pause: 'Pause',
      resume: 'Resume',
      densityLabel: 'Telemetry Density',
      densityChartTitle: 'Telemetry Density — 60s Event Volume Spikes',
      gpuOffloadActive: 'GPU DPI Offload',
      cpuFallback: 'CPU Fallback',
      expand: 'Expand',
      collapse: 'Collapse',
      gpuCardTitle: 'GPU Stream Anomaly Offload',
      switchToGpu: 'Switch to GPU',
      gpuActive: 'GPU Active',
    },
    globalThreatIntel: {
      kicker: 'Global Threat Intelligence',
      heading: 'Top 3 Emerging CVEs & Deployed Infrastructure Exposure',
      syncFeed: 'Sync Feed',
      syncing: 'Syncing...',
      openFeed: 'Open Threat Intel Feed',
      fleetImpact: 'Deployed Fleet Impact',
      remediationPlan: 'Remediation Plan',
      hideRemediation: 'Hide Remediation',
      stageVirtualPatch: 'Stage Virtual Patch',
      virtualPatchStaged: 'Virtual Patch Staged',
      gpuUseCasesTitle: 'GPU-Accelerated SOC & Sovereign AI Defense Use Cases',
      runContainment: 'Run Synchronized CVE Containment',
    },
    gpuOps: {
      profilerTabLabel: '05. Compute Performance Profiler',
      profilerKicker: 'Compute Performance Profiler',
      profilerHeading: 'Synthetic GPU Inference Stress Test & Real-Time Core Priority Pinning',
      startStressTest: 'Start GPU Stress Test',
      rerunStressTest: 'Re-Run GPU Stress Test',
      stopStressTest: 'Stop Stress Test',
      reset: 'Reset',
      exportJson: 'Export JSON',
      prioritySectionTitle: 'Real-Time GPU Inference Priority & Dedicated Core Pinning',
      fairShareQueue: 'Fair-Share Queue',
      blackOpsPriority: 'BlackOps Real-Time Priority',
      pinAllCritical: 'Pin All Critical Models',
      unpinAll: 'Unpin All',
      monitorKicker: 'AI Inference GPU Telemetry',
      monitorHeading: 'Real-Time GPU Utilization, Model Inference Latency & Cluster Thermal Heatmap',
      simulateBlackOpsSurge: 'Simulate BlackOps Surge',
      triggerThreatSweep: 'Trigger Threat Sweep',
      coolingBoostOn: 'Cooling Boost ON',
      coolingBoostOff: 'Cooling Boost',
      liveStream: 'Live Stream',
      paused: 'Paused',
      latencyChartTitle: 'Model Inference Latency (ms) — Behavioral Model & Threat Sweeping Agents',
      loadChartTitle: '60s AI Inference Load Distribution (%)',
      thermalHistoryTitle: 'Thermal Load History (°C) — Real-Time Per-GPU Watch',
      thermalHeatmapTitle: 'Thermal Distribution Heatmap — Node Cluster GPU Core Zones (32 Die Sensors)',
      thermalLogTitle: 'Real-Time Thermal Threshold Event Log',
      perGpuTelemetryTitle: 'Per-GPU Compute, Temperature & VRAM Telemetry',
    },
    incidentControls: {
      copyToClipboard: 'Copy to Clipboard',
      copyAll: 'Copy All',
      copied: 'Copied',
      severityLevelLabel: 'Severity Level',
      severityAll: 'All Incidents',
      severityHighOnly: 'High-Severity Threats Only',
      severityCriticalOnly: 'Critical Threats Only',
      severityMediumLow: 'Medium & Low Only',
      resetFilters: 'Reset Timeline Filters',
    },
    predictiveOps: {
      exportSnapshot: 'Export Predictive Snapshot',
      exportingSnapshot: 'Compiling Snapshot...',
      snapshotExportedPrefix: 'Predictive snapshot exported',
      recalculateForecast: 'Recalculate Behavioral Forecast',
      recalculating: 'Recalculating Trajectory...',
      regionalHeatmapKicker: 'D3 Kill-Chain Origin Matrix',
      regionalHeatmapTitle: 'Regional Threat Distribution Heatmap',
      regionalHeatmapSubtitle: 'Maps incoming incident telemetry source regions against active MITRE ATT&CK kill-chain phases using a color-coded D3 matrix and geographic overlay.',
      allSeverities: 'All Severities',
      highCriticalOnly: 'High & Critical',
      activePhaseLegend: 'Active Phase',
      projectedPhaseLegend: 'Projected Next',
      geoOverlayTitle: 'D3 Color-Coded Origin Overlay',
      selectedCellLabel: 'Selected Telemetry Cluster',
      sourceIpsLabel: 'Source IPs',
      mitreTechniquesLabel: 'MITRE Techniques',
      intensityLabel: 'Heat Index',
      correlatedEventsLabel: 'Events',
      noCellEvents: 'No direct telemetry events mapped to this region and kill-chain phase under the active filter.',
    },
  },
  fr: {
    nav: {
      architecture: 'Architecture',
      pqcCompliance: 'PQC & Conformité',
      greenDc: 'Green DC',
      research: 'Recherche',
      investorsBilling: 'Investisseurs',
      openConsole: 'Console SOC',
      website: 'Site Web',
      exportReport: 'Exporter Rapport',
      threatSweep: 'Scan Menaces',
    },
    landingNav: {
      cyberDefense: 'Cyberdéfense',
      quantumCompliance: 'Quantique & Conformité',
      infraAssurance: 'Résilience Infra',
      cloudPartners: 'Cloud & Partenaires',
      investorsLicensing: 'Investisseurs & Licences',
      inspectHardwareAudit: 'Audit Matériel & SBOM',
      qkdFlowMatrix: 'Matrice QKD & Flux',
    },
    consoleNav: {
      groups: {
        operations: 'Opérations & Cartes',
        architectureZtna: 'Architecture & ZTNA',
        defenseFleet: 'Flotte & Périmètre',
        aiAutomation: 'IA & Automatisation',
        governanceInvestors: 'Conformité, ESG & IR',
      },
      tabs: {
        overview: 'Vue SOC',
        military_defense: 'Défense Militaire & OpenStack',
        cti_maps: 'Cartes CTI',
        infra_status: 'Statut Infra (Sat/Fibre)',
        threat_intel: 'Flux Threat Intel',
        dark_web_intel: 'Veille Dark Web',
        zero_day_intel: 'Veille Zero-Day (KEV/CVE)',
        architecture: 'Architecture Système',
        topology: 'Topologie Réseau',
        ztna: 'Zero Trust (ZTNA)',
        file_gateway: 'Passerelle PQC OT/IT',
        pqc_readiness: 'Maturité PQC (SP 800-227)',
        firewalls: 'Pare-feux Multi-OS',
        edr: 'Sondes EDR / XDR',
        telemetry_matrix: 'Matrice de Surface',
        discovery: 'Découverte Réseau',
        lifecycle: 'Cycle de Vie Actifs',
        hardware_audit: 'Audit Matériel & SBOM',
        predictive: 'IA Prédictive',
        soar: 'Playbooks SOAR',
        red_team: 'Opérations Red Team',
        sandbox: 'Bac à Sable',
        training: 'Entraînement IA',
        dora_compliance: 'Tableau CISO DORA',
        nis2_recyf: 'NIS2, RéCyF & Audit SI',
        siem_hub: 'Hub SIEM (Splunk · QRadar · OSS)',
        telecom_carrier: 'SOC Opérateur Télécom (5G · LI)',
        legal_vault: 'Coffre Preuves Légales',
        chain_of_custody: 'Chaîne de Conservation',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Crises Critiques & SQL PITR',
        health: 'Santé Système & DORA',
        green_dc: 'Datacenter Vert',
        knowledge: 'Recherche & Glossaire',
        oss_sbom: 'Stack OSS (BSD·MIT·Apache)',
        billing: 'Investisseurs & Licences',
      },
      actions: {
        ruleSynthesizer: 'Synthétiseur Règles',
        cloudSync: 'Synchro Cloud',
        synced: 'Synchronisé',
        signOut: 'Déconnexion',
        collapseSidebar: 'Réduire le menu',
        expandSidebar: 'Déplier le menu',
        analyzing: 'Analyse...',
        language: 'Langue',
        openMenu: 'Ouvrir le menu',
        closeMenu: 'Fermer le menu',
      },
      search: {
        placeholder: 'Rechercher équipements, incidents ou modules...',
        shortPlaceholder: 'Rechercher SOC...',
        all: 'Tout',
        devices: 'Équipements',
        incidents: 'Incidents',
        sections: 'Sections',
        noResults: 'Aucun équipement, incident ou module correspondant.',
        quickJump: 'Accès rapide',
        deviceKindFirewall: 'Pare-feu',
        deviceKindSensor: 'Sonde EDR',
        deviceKindAsset: 'Actif',
        incidentKindActive: 'Incident actif',
        incidentKindPlaybook: 'Playbook SOAR',
        incidentKindAlert: 'Événement',
        sectionKindTool: 'Outil',
        navigateHint: 'Entrée pour ouvrir · Échap pour fermer',
      },
      breadcrumb: {
        ariaLabel: 'Fil d’Ariane de l’espace de travail',
        backTo: 'Retour à',
        previousView: 'Revenir à',
        deepLinkContext: 'Sélection',
      },
    },
    hero: {
      kicker: 'Architecture Défense Souveraine · LPM OIV & SecNumCloud 3.2 · NIST FIPS 203/204 & ETSI QKD 014',
      headline: 'Cyberdéfense de Grade Militaire pour Infrastructures Souveraines et Critiques',
      subheadline:
        'AegisCore délivre un plan de commandement durci pour les enclaves de défense, datacenters souverains, câbles sous-marins, réseaux énergétiques et opérateurs régulés. Unifiez pare-feux multi-OS, microsegmentation ZTNA, audit matériel TPM 2.0 et firmware OOB en masse, liens optiques ETSI GS QKD 014 et liens post-quantiques.',
      primaryCta: 'Ouvrir la Console SOC',
      secondaryCta: 'Livres Blancs & Glossaire',
      imageCaptionTitle: 'Plan de Commande Souverain · Zero-Trust sur 4 Domaines',
      imageCaptionBody:
        'Campus IT, Datacenters Spine-Leaf refroidis par liquide (PUE 1,14), DMZ Industrielle et cellules OT/ICS Purdue L0–L3.',
    },
    sections: {
      microsegKicker: 'Microsegmentation Zero-Trust sur 4 Domaines',
      microsegTitle: 'Aucun angle mort entre l’IT d’entreprise, les Datacenters souverains et l’OT/ICS.',
      pqcKicker: 'Sécurité Post-Quantique (NIST FIPS 203 / 204 / 205)',
      pqcTitle: 'Protection contre la capture différée sur le transit, le stockage et les archives.',
      complianceTitle: 'Contrôles techniques natifs pour NIST, NIS2, ANSSI, PCI-DSS v4.0.1 & DORA',
      greenDcKicker: 'Ingénierie Datacenter Vert · ISO/IEC 30134 & EU EED 2023/1791',
      greenDcTitle: 'Une architecture cyber conçue pour réduire l’énergie, le refroidissement et l’empreinte Scope 3.',
      edrKicker: 'EDR Noyau & Orchestration Pare-Feu Multi-OS',
      edrTitle: 'Forensique mémoire sous 2 ms couplée au confinement périmétrique et aux tests DORA.',
      researchKicker: 'Livres Blancs, Blog Technique, Glossaire & Sources Académiques',
      researchTitle: 'Publications cryptographiques, analyses réglementaires et bibliographie académique avec ISBN.',
      investorsKicker: 'Pitch Pré-Amorçage · Partenaires Pilotes MVP & Investisseurs',
      investorsTitle: 'Startup cybersécurité en pré-amorçage — 0 client en production et 0 investisseur externe à ce jour. Plateforme MVP ouverte à la diligence technique.',
      contactKicker: 'Évaluation Technique',
      contactTitle: 'Planifier une revue d’architecture PQC, conformité DORA et microsegmentation.',
    },
    dora: {
      cardTitle: 'Tableau de Préparation aux Incidents DORA (UE 2022/2554)',
      cardSubtitle: 'Agrégation de la disponibilité flotte, des métriques de reprise automatisée et des tests périodiques Chapitre IV en un rapport prêt pour audit.',
      compositeLabel: 'Score Global DORA',
      uptimePillar: 'Ch. II — Disponibilité & Risque TIC',
      recoveryPillar: 'Ch. III — Reprise Automatisée (RTO/RPO)',
      testingPillar: 'Ch. IV — Tests TLPT & Bac à Sable',
      exportButton: 'Exporter Rapport DORA Prêt Audit',
      exporting: 'Signature en cours...',
      exportedNotice: 'Attestation DORA Art. 5–27 signée téléchargée avec sceau SLH-DSA-256f.',
    },
    greenDc: {
      title: 'Tableau de Bord Datacenter Vert & Efficacité Énergétique',
      subtitle: 'PUE par actif, surcharge de refroidissement, empreinte carbone et tendances de puissance D3 conformes ISO/IEC 30134 & EU EED 2023/1791.',
      totalPower: 'Puissance Totale',
      avgPue: 'PUE Pondéré Flotte',
      coolingOverhead: 'Surcharge Refroidissement',
      carbonFootprint: 'Carbone Scope 2 / Jour',
      xdpEfficiency: 'Rendement eBPF XDP',
      exportBtn: 'Exporter Télémétrie ISO 30134 JSON',
    },
    kpi: {
      title: 'Matrice KPI & KRI Cybersécurité Entreprise',
      subtitle: 'Indicateurs opérationnels de détection, remédiation, cryptographie et résilience suivis en continu sur IT, Datacenters et OT/ICS.',
    },
    knowledge: {
      title: 'Centre de Recherche : Livres Blancs, Blog, Glossaire & Bibliographie',
      subtitle: 'Publications techniques, articles d’ingénierie, glossaire opérationnel et ouvrages de référence avec ISBN-13 vérifiés.',
      tabWhitePapers: 'Livres Blancs',
      tabBlog: 'Blog Ingénierie',
      tabGlossary: 'Glossaire',
      tabAcademic: 'Sources & ISBN',
      readArticle: 'Lire la Publication',
      downloadPaper: 'Télécharger (.md)',
      copyCitation: 'Copier Citation',
    },
    billing: {
      title: 'Licences Entreprise, Paiements & Relations Investisseurs',
      subtitle: 'Simulateur de licences MVP (SEPA Instant, SWIFT, Carte PCI SAQ-A), profils cibles partenaires pilotes (0 client en production) et statut pré-amorçage (0 investisseur externe).',
      investorsHeading: 'Capitalisation Pré-Amorçage & Pitch Investisseurs (0 Investisseur)',
      customersHeading: 'Profils Cibles Partenaires MVP (0 Client en Production)',
      checkoutHeading: 'Souscription Entreprise & Règlement Sécurisé',
      submitOrder: 'Émettre Commande & Reçu Vérifié',
      verifyingOrder: 'Vérification en cours...',
    },
    telemetryDrawer: {
      streamTitle: 'Flux Noyau & Réseau Temps Réel',
      pause: 'Pause',
      resume: 'Reprendre',
      densityLabel: 'Densité Télémétrie',
      densityChartTitle: 'Densité Télémétrie — Pics de Volume 60s',
      gpuOffloadActive: 'Déchargement DPI GPU',
      cpuFallback: 'Mode CPU',
      expand: 'Déplier',
      collapse: 'Réduire',
      gpuCardTitle: 'Accélération GPU Flux & Anomalies',
      switchToGpu: 'Activer GPU',
      gpuActive: 'GPU Actif',
    },
    globalThreatIntel: {
      kicker: 'Renseignement Menaces Mondial',
      heading: 'Top 3 CVE Émergentes & Exposition de la Flotte Déployée',
      syncFeed: 'Synchroniser',
      syncing: 'Synchro...',
      openFeed: 'Ouvrir Flux Threat Intel',
      fleetImpact: 'Impact Flotte Déployée',
      remediationPlan: 'Plan de Remédiation',
      hideRemediation: 'Masquer Remédiation',
      stageVirtualPatch: 'Préparer Patch Virtuel',
      virtualPatchStaged: 'Patch Virtuel Prêt',
      gpuUseCasesTitle: 'Cas d’Usage GPU SOC & Défense IA Souveraine',
      runContainment: 'Lancer Confinement CVE Synchronisé',
    },
    gpuOps: {
      profilerTabLabel: '05. Profileur de Performance Calcul',
      profilerKicker: 'Profileur de Performance Calcul',
      profilerHeading: 'Test de Charge Inférence GPU & Épinglage de Cœurs Temps Réel',
      startStressTest: 'Lancer Stress Test GPU',
      rerunStressTest: 'Relancer Stress Test GPU',
      stopStressTest: 'Arrêter Test',
      reset: 'Réinitialiser',
      exportJson: 'Exporter JSON',
      prioritySectionTitle: 'Priorité Inférence GPU Temps Réel & Épinglage Cœurs Dédiés',
      fairShareQueue: 'File Équitable',
      blackOpsPriority: 'Priorité Temps Réel BlackOps',
      pinAllCritical: 'Épingler Modèles Critiques',
      unpinAll: 'Tout Libérer',
      monitorKicker: 'Télémétrie GPU Inférence IA',
      monitorHeading: 'Utilisation GPU Temps Réel, Latence Modèles & Carte Thermique Cluster',
      simulateBlackOpsSurge: 'Simuler Pic BlackOps',
      triggerThreatSweep: 'Lancer Scan Menaces',
      coolingBoostOn: 'Refroidissement Actif',
      coolingBoostOff: 'Boost Refroidissement',
      liveStream: 'Flux Direct',
      paused: 'En Pause',
      latencyChartTitle: 'Latence Inférence Modèles (ms) — Comportemental & Scan Menaces',
      loadChartTitle: 'Répartition Charge Inférence IA 60s (%)',
      thermalHistoryTitle: 'Historique Charge Thermique (°C) — Suivi Temps Réel par GPU',
      thermalHeatmapTitle: 'Carte Thermique Cluster — Zones Cœurs GPU (32 Capteurs)',
      thermalLogTitle: 'Journal Temps Réel des Seuils Thermiques',
      perGpuTelemetryTitle: 'Télémétrie Calcul, Température & VRAM par GPU',
    },
    incidentControls: {
      copyToClipboard: 'Copier la commande',
      copyAll: 'Tout copier',
      copied: 'Copié',
      severityLevelLabel: 'Niveau de sévérité',
      severityAll: 'Tous les incidents',
      severityHighOnly: 'Menaces critiques et élevées uniquement',
      severityCriticalOnly: 'Menaces critiques uniquement',
      severityMediumLow: 'Sévérité moyenne et faible',
      resetFilters: 'Réinitialiser les filtres',
    },
    predictiveOps: {
      exportSnapshot: 'Exporter Instantané Prédictif',
      exportingSnapshot: 'Compilation...',
      snapshotExportedPrefix: 'Instantané prédictif exporté',
      recalculateForecast: 'Recalculer Prévision Comportementale',
      recalculating: 'Recalcul de Trajectoire...',
      regionalHeatmapKicker: 'Matrice D3 Origine × Kill-Chain',
      regionalHeatmapTitle: 'Carte Thermique de Distribution Régionale des Menaces',
      regionalHeatmapSubtitle: 'Cartographie les régions sources de la télémétrie incidente face aux phases actives de la kill-chain MITRE ATT&CK via une matrice D3 et une superposition géographique.',
      allSeverities: 'Toutes sévérités',
      highCriticalOnly: 'Critique & Élevée',
      activePhaseLegend: 'Phase Active',
      projectedPhaseLegend: 'Phase Projetée',
      geoOverlayTitle: 'Superposition Géographique D3',
      selectedCellLabel: 'Cluster Sélectionné',
      sourceIpsLabel: 'IPs Sources',
      mitreTechniquesLabel: 'Techniques MITRE',
      intensityLabel: 'Indice Thermique',
      correlatedEventsLabel: 'Événements',
      noCellEvents: 'Aucun événement de télémétrie mappé sur cette région et phase selon le filtre actif.',
    },
  },
  de: {
    nav: {
      architecture: 'Architektur',
      pqcCompliance: 'PQC & Compliance',
      greenDc: 'Green DC',
      research: 'Forschung',
      investorsBilling: 'Investoren',
      openConsole: 'SOC-Konsole',
      website: 'Webseite',
      exportReport: 'Bericht exportieren',
      threatSweep: 'Bedrohungsscan',
    },
    landingNav: {
      cyberDefense: 'Cyberabwehr',
      quantumCompliance: 'Quanten & Compliance',
      infraAssurance: 'Infra-Resilienz',
      cloudPartners: 'Cloud & Partner',
      investorsLicensing: 'Investoren & Lizenzen',
      inspectHardwareAudit: 'Hardware- & SBOM-Audit',
      qkdFlowMatrix: 'QKD- & Flussmatrix',
    },
    consoleNav: {
      groups: {
        operations: 'Betrieb & Karten',
        architectureZtna: 'Architektur & ZTNA',
        defenseFleet: 'Flotte & Perimeter',
        aiAutomation: 'KI & Automatisierung',
        governanceInvestors: 'Compliance, ESG & IR',
      },
      tabs: {
        overview: 'SOC-Übersicht',
        military_defense: 'Militärabwehr & OpenStack',
        cti_maps: 'CTI-Bedrohungskarten',
        infra_status: 'Infra-Status (Sat/Glasfaser)',
        threat_intel: 'Threat-Intel-Feed',
        dark_web_intel: 'Dark-Web-Threat-Intel',
        zero_day_intel: 'Zero-Day-Intel (KEV/CVE)',
        architecture: 'Systemarchitektur',
        topology: 'Netzwerktopologie',
        ztna: 'Zero Trust (ZTNA)',
        file_gateway: 'OT/IT-PQC-Gateway',
        pqc_readiness: 'PQC-Reifegrad (SP 800-227)',
        firewalls: 'Multi-OS-Firewalls',
        edr: 'EDR / XDR-Sensoren',
        telemetry_matrix: 'Oberflächenmatrix',
        discovery: 'Netzwerkerkennung',
        lifecycle: 'Asset-Lebenszyklus',
        hardware_audit: 'Hardware- & SBOM-Audit',
        predictive: 'Prädiktive KI',
        soar: 'KI-SOAR-Playbooks',
        red_team: 'Red-Team-Ops',
        sandbox: 'Virtuelle Sandbox',
        training: 'Modelltraining',
        dora_compliance: 'DORA CISO-Dashboard',
        nis2_recyf: 'NIS2 & RéCyF SI-Hub',
        siem_hub: 'SIEM-Hub (Splunk · QRadar · OSS)',
        telecom_carrier: 'Telekom Carrier-SOC (5G · LI)',
        legal_vault: 'Rechtsbeweis-Tresor',
        chain_of_custody: 'Beweismittelkette',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Krisensektoren & SQL PITR',
        health: 'Systemstatus & DORA',
        green_dc: 'Grünes Rechenzentrum',
        knowledge: 'Forschung & Glossar',
        oss_sbom: 'OSS-Stack (BSD·MIT·Apache)',
        billing: 'Investoren & Lizenzen',
      },
      actions: {
        ruleSynthesizer: 'Regel-Synthesizer',
        cloudSync: 'Cloud-Sync',
        synced: 'Synchronisiert',
        signOut: 'Abmelden',
        collapseSidebar: 'Seitenleiste einklappen',
        expandSidebar: 'Seitenleiste ausklappen',
        analyzing: 'Analysiert...',
        language: 'Sprache',
        openMenu: 'Menü öffnen',
        closeMenu: 'Menü schließen',
      },
      search: {
        placeholder: 'Geräte, Vorfälle oder Bereiche suchen...',
        shortPlaceholder: 'SOC durchsuchen...',
        all: 'Alle',
        devices: 'Geräte',
        incidents: 'Vorfälle',
        sections: 'Bereiche',
        noResults: 'Keine passenden Geräte, Vorfälle oder Bereiche.',
        quickJump: 'Schnellzugriff',
        deviceKindFirewall: 'Firewall',
        deviceKindSensor: 'EDR-Sensor',
        deviceKindAsset: 'Asset',
        incidentKindActive: 'Aktiver Vorfall',
        incidentKindPlaybook: 'SOAR-Playbook',
        incidentKindAlert: 'Telemetrie',
        sectionKindTool: 'Werkzeug',
        navigateHint: 'Enter zum Öffnen · Esc zum Schließen',
      },
      breadcrumb: {
        ariaLabel: 'Arbeitsbereich-Navigationspfad',
        backTo: 'Zurück zu',
        previousView: 'Zurück zu',
        deepLinkContext: 'Auswahl',
      },
    },
    hero: {
      kicker: 'Souveräne Verteidigungsarchitektur · LPM OIV & SecNumCloud 3.2 · NIST FIPS 203/204 & ETSI QKD 014',
      headline: 'Militärische Cyberabwehr für souveräne und kritische Infrastrukturen',
      subheadline:
        'AegisCore liefert gehärtete Command-and-Control-Sicherheit für Verteidigungsenklaven, souveräne Rechenzentren, Unterseekabel-Korridore, Energienetze und regulierte Betreiber. Vereint Multi-OS-Firewalls, ZTNA-Mikrosegmentierung, TPM-2.0-Hardware- und OOB-Firmware-Audits, ETSI-GS-QKD-014-Schlüssellinks und Post-Quanten-Trunks.',
      primaryCta: 'Live SOC-Konsole öffnen',
      secondaryCta: 'Whitepapers & Glossar',
      imageCaptionTitle: 'Souveräne Leitstelle · Zero-Trust über alle 4 Domänen',
      imageCaptionBody:
        'Enterprise-IT, flüssigkeitsgekühlte Spine-Leaf-Rechenzentren (PUE 1,14), Industrie-DMZ und Purdue-L0–L3-OT/ICS-Zellen.',
    },
    sections: {
      microsegKicker: '4-Domänen-Zero-Trust-Mikrosegmentierung',
      microsegTitle: 'Keine blinden Flecken zwischen Unternehmens-IT, souveränen Rechenzentren und OT/ICS.',
      pqcKicker: 'Post-Quanten-Datensicherheit (NIST FIPS 203 / 204 / 205)',
      pqcTitle: 'Schutz vor Harvest-Now-Decrypt-Later-Angriffen für Transit, Speicher und Langzeitarchive.',
      complianceTitle: 'Native technische Kontrollen für NIST, NIS2, ANSSI, PCI-DSS v4.0.1 & DORA',
      greenDcKicker: 'Nachhaltiges Rechenzentrums-Engineering · ISO/IEC 30134 & EU EED 2023/1791',
      greenDcTitle: 'Sicherheitsarchitektur zur Senkung von Stromverbrauch, Kühlungs-Overhead und Scope-3-Hardwareabfall.',
      edrKicker: 'Kernel-EDR & Multi-OS-Firewall-Orchestrierung',
      edrTitle: 'Speicherforensik unter 2 ms gekoppelt an Perimeter-Eindämmung und DORA-Resilienztests.',
      researchKicker: 'Whitepapers, Engineering-Blog, Glossar & Akademische Quellen',
      researchTitle: 'Kryptographie-Studien, Regulierungsanalysen und geprüfte ISBN-Fachliteratur.',
      investorsKicker: 'Pre-Seed MVP Pitch · Design-Partner & Seed-Investoren',
      investorsTitle: 'Pre-Seed-Startup ohne externe Investoren und ohne Produktivkunden – Live-MVP für technische Due Diligence und Pilotprojekte.',
      contactKicker: 'Technische Evaluierung',
      contactTitle: 'Architektur-Review für PQC, DORA-Compliance und Mikrosegmentierung anfragen.',
    },
    dora: {
      cardTitle: 'DORA-Vorfallbereitschafts-Scorecard (EU 2022/2554)',
      cardSubtitle: 'Aggregiert Flotten-Verfügbarkeit, automatisierte Wiederherstellungsmetriken und periodische Kapitel-IV-Tests zu einem prüfungsfähigen Bericht.',
      compositeLabel: 'Gesamtbereitschaft',
      uptimePillar: 'Kap. II — Verfügbarkeit & IKT-Risiko',
      recoveryPillar: 'Kap. III — Autom. Wiederherstellung (RTO/RPO)',
      testingPillar: 'Kap. IV — Periodische TLPT- & Sandbox-Tests',
      exportButton: 'Prüfungsfähigen DORA-Bericht exportieren',
      exporting: 'Bericht wird signiert...',
      exportedNotice: 'Signierte DORA-Art.-5–27-Bescheinigung mit SLH-DSA-256f-Siegel heruntergeladen.',
    },
    greenDc: {
      title: 'Green Data Center Energie- & CO₂-Effizienz-Dashboard',
      subtitle: 'PUE je Infrastruktur-Asset, Kühlungs-Overhead, CO₂-Fußabdruck und D3-Leistungstrends nach ISO/IEC 30134 & EU EED 2023/1791.',
      totalPower: 'Gesamtleistung',
      avgPue: 'Gewichteter Flotten-PUE',
      coolingOverhead: 'Kühlungs-Overhead',
      carbonFootprint: 'Tägliche Scope-2-CO₂e',
      xdpEfficiency: 'eBPF-XDP-Leistungsratio',
      exportBtn: 'ISO 30134 Telemetrie JSON exportieren',
    },
    kpi: {
      title: 'Cybersicherheits-KPI- & KRI-Governance-Matrix',
      subtitle: 'Operative Kennzahlen für Erkennung, Behebung, Kryptographie und Resilienz über IT, Rechenzentren und OT/ICS.',
    },
    knowledge: {
      title: 'Forschungsbibliothek: Whitepapers, Blog, Glossar & Fachliteratur',
      subtitle: 'Technische Studien, Fachartikel, Sicherheitsglossar und akademische Standardwerke mit verifizierten ISBN-13-Angaben.',
      tabWhitePapers: 'Whitepapers',
      tabBlog: 'Engineering-Blog',
      tabGlossary: 'Glossar',
      tabAcademic: 'Quellen & ISBNs',
      readArticle: 'Volltext lesen',
      downloadPaper: 'Brief herunterladen (.md)',
      copyCitation: 'Zitat kopieren',
    },
    billing: {
      title: 'Unternehmenslizenzen, Zahlungsabwicklung & Investor Relations',
      subtitle: 'Interaktiver MVP-Lizenzrechner (SEPA Instant, SWIFT, PCI SAQ-A), Zielprofile für Design-Partner (0 Produktivkunden) und unabhängiger Pre-Seed-Status (0 externe Investoren).',
      investorsHeading: 'Pre-Seed-Kapitalstruktur & Investoren-Pitch (0 Externe Investoren)',
      customersHeading: 'Zielprofile für MVP-Design-Partner (0 Produktivkunden)',
      checkoutHeading: 'Unternehmensabonnement & Sichere Zahlung',
      submitOrder: 'Verifizierte Bestellung & Beleg erstellen',
      verifyingOrder: 'Bestellung wird geprüft...',
    },
    telemetryDrawer: {
      streamTitle: 'Echtzeit-Kernel- & Fluss-Stream',
      pause: 'Pause',
      resume: 'Fortsetzen',
      densityLabel: 'Telemetriedichte',
      densityChartTitle: 'Telemetriedichte — 60s-Ereignisspitzen',
      gpuOffloadActive: 'GPU-DPI-Offload',
      cpuFallback: 'CPU-Fallback',
      expand: 'Erweitern',
      collapse: 'Einklappen',
      gpuCardTitle: 'GPU-Stream-Anomalie-Offload',
      switchToGpu: 'Auf GPU wechseln',
      gpuActive: 'GPU Aktiv',
    },
    globalThreatIntel: {
      kicker: 'Globale Bedrohungsintelligenz',
      heading: 'Top 3 neue CVEs & Auswirkung auf aktive Infrastruktur',
      syncFeed: 'Feed syncen',
      syncing: 'Synct...',
      openFeed: 'Threat-Intel-Feed öffnen',
      fleetImpact: 'Flotten-Auswirkung',
      remediationPlan: 'Maßnahmenplan',
      hideRemediation: 'Ausblenden',
      stageVirtualPatch: 'Virtuellen Patch vormerken',
      virtualPatchStaged: 'Virtueller Patch vorgemerkt',
      gpuUseCasesTitle: 'GPU-beschleunigte SOC- & Souveräne KI-Anwendungsfälle',
      runContainment: 'Synchronisierte CVE-Eindämmung starten',
    },
    gpuOps: {
      profilerTabLabel: '05. Compute-Performance-Profiler',
      profilerKicker: 'Compute-Performance-Profiler',
      profilerHeading: 'Synthetischer GPU-Inferenz-Stresstest & Echtzeit-Kern-Pinning',
      startStressTest: 'GPU-Stresstest starten',
      rerunStressTest: 'Stresstest wiederholen',
      stopStressTest: 'Stresstest stoppen',
      reset: 'Zurücksetzen',
      exportJson: 'JSON exportieren',
      prioritySectionTitle: 'Echtzeit-GPU-Inferenzpriorität & dediziertes Kern-Pinning',
      fairShareQueue: 'Fair-Share-Warteschlange',
      blackOpsPriority: 'BlackOps Echtzeit-Priorität',
      pinAllCritical: 'Alle kritischen Modelle pinnen',
      unpinAll: 'Alle lösen',
      monitorKicker: 'KI-Inferenz-GPU-Telemetrie',
      monitorHeading: 'Echtzeit-GPU-Auslastung, Modell-Latenz & Cluster-Wärmekarte',
      simulateBlackOpsSurge: 'BlackOps-Spitze simulieren',
      triggerThreatSweep: 'Bedrohungsscan starten',
      coolingBoostOn: 'Kühlungs-Boost EIN',
      coolingBoostOff: 'Kühlungs-Boost',
      liveStream: 'Live-Stream',
      paused: 'Pausiert',
      latencyChartTitle: 'Modell-Inferenzlatenz (ms) — Verhaltensmodell & Scan-Agenten',
      loadChartTitle: '60s KI-Inferenz-Lastverteilung (%)',
      thermalHistoryTitle: 'Thermischer Lastverlauf (°C) — Echtzeit pro GPU',
      thermalHeatmapTitle: 'Thermische Verteilungs-Heatmap — GPU-Kernzonen (32 Sensoren)',
      thermalLogTitle: 'Echtzeit-Ereignisprotokoll thermischer Schwellenwerte',
      perGpuTelemetryTitle: 'Rechenlast, Temperatur & VRAM je GPU',
    },
    incidentControls: {
      copyToClipboard: 'In Zwischenablage kopieren',
      copyAll: 'Alle kopieren',
      copied: 'Kopiert',
      severityLevelLabel: 'Schweregrad',
      severityAll: 'Alle Vorfälle',
      severityHighOnly: 'Nur hohe & kritische Bedrohungen',
      severityCriticalOnly: 'Nur kritische Bedrohungen',
      severityMediumLow: 'Nur Mittel & Niedrig',
      resetFilters: 'Timeline-Filter zurücksetzen',
    },
    predictiveOps: {
      exportSnapshot: 'Prognose-Snapshot exportieren',
      exportingSnapshot: 'Snapshot wird erstellt...',
      snapshotExportedPrefix: 'Prognose-Snapshot exportiert',
      recalculateForecast: 'Verhaltensprognose neu berechnen',
      recalculating: 'Trajektorie wird berechnet...',
      regionalHeatmapKicker: 'D3 Ursprungs- × Kill-Chain-Matrix',
      regionalHeatmapTitle: 'Regionale Bedrohungsverteilungs-Heatmap',
      regionalHeatmapSubtitle: 'Ordnet eingehende Telemetrie-Quellregionen den aktiven MITRE-ATT&CK-Kill-Chain-Phasen über eine farbcodierte D3-Matrix und Weltkarten-Überlagerung zu.',
      allSeverities: 'Alle Schweregrade',
      highCriticalOnly: 'Hoch & Kritisch',
      activePhaseLegend: 'Aktive Phase',
      projectedPhaseLegend: 'Prognostiziert',
      geoOverlayTitle: 'Farbcodiertes D3-Geo-Overlay',
      selectedCellLabel: 'Ausgewählter Cluster',
      sourceIpsLabel: 'Quell-IPs',
      mitreTechniquesLabel: 'MITRE-Techniken',
      intensityLabel: 'Wärmeindex',
      correlatedEventsLabel: 'Ereignisse',
      noCellEvents: 'Keine Telemetrieereignisse für diese Region und Phase unter dem aktuellen Filter.',
    },
  },
  es: {
    nav: {
      architecture: 'Arquitectura',
      pqcCompliance: 'PQC y Normativa',
      greenDc: 'Green DC',
      research: 'Investigación',
      investorsBilling: 'Inversores',
      openConsole: 'Consola SOC',
      website: 'Sitio Web',
      exportReport: 'Exportar Informe',
      threatSweep: 'Escaneo Amenazas',
    },
    landingNav: {
      cyberDefense: 'Ciberdefensa',
      quantumCompliance: 'Cuántica y Normativa',
      infraAssurance: 'Resiliencia Infra',
      cloudPartners: 'Cloud y Socios',
      investorsLicensing: 'Inversores y Licencias',
      inspectHardwareAudit: 'Auditoría Hardware y SBOM',
      qkdFlowMatrix: 'Matriz QKD y Flujos',
    },
    consoleNav: {
      groups: {
        operations: 'Operaciones y Mapas',
        architectureZtna: 'Arquitectura y ZTNA',
        defenseFleet: 'Flota y Perímetro',
        aiAutomation: 'IA y Automatización',
        governanceInvestors: 'Cumplimiento, ESG e IR',
      },
      tabs: {
        overview: 'Resumen SOC',
        military_defense: 'Defensa Militar y OpenStack',
        cti_maps: 'Mapas CTI',
        infra_status: 'Estado Infra (Sat/Fibra)',
        threat_intel: 'Feed Threat Intel',
        dark_web_intel: 'Inteligencia Dark Web',
        zero_day_intel: 'Inteligencia Zero-Day (KEV/CVE)',
        architecture: 'Arquitectura del Sistema',
        topology: 'Topología de Red',
        ztna: 'Zero Trust (ZTNA)',
        file_gateway: 'Pasarela PQC OT/IT',
        pqc_readiness: 'Preparación PQC (SP 800-227)',
        firewalls: 'Firewalls Multi-OS',
        edr: 'Sensores EDR / XDR',
        telemetry_matrix: 'Matriz de Superficie',
        discovery: 'Descubrimiento de Red',
        lifecycle: 'Ciclo de Vida',
        hardware_audit: 'Auditoría Hardware y SBOM',
        predictive: 'IA Predictiva',
        soar: 'Playbooks SOAR',
        red_team: 'Operaciones Red Team',
        sandbox: 'Sandbox Virtual',
        training: 'Entrenamiento IA',
        dora_compliance: 'Panel CISO DORA',
        nis2_recyf: 'Gobernanza NIS2 y RéCyF',
        siem_hub: 'Hub SIEM (Splunk · QRadar · OSS)',
        telecom_carrier: 'SOC Operador Telecom (5G · LI)',
        legal_vault: 'Bóveda de Pruebas Legales',
        chain_of_custody: 'Cadena de Custodia',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Crisis Críticas y SQL PITR',
        health: 'Estado Sistema y DORA',
        green_dc: 'Centro de Datos Verde',
        knowledge: 'Investigación y Glosario',
        oss_sbom: 'Stack OSS (BSD·MIT·Apache)',
        billing: 'Inversores y Licencias',
      },
      actions: {
        ruleSynthesizer: 'Sintetizador Reglas',
        cloudSync: 'Sincro Nube',
        synced: 'Sincronizado',
        signOut: 'Cerrar sesión',
        collapseSidebar: 'Contraer menú',
        expandSidebar: 'Expandir menú',
        analyzing: 'Analizando...',
        language: 'Idioma',
        openMenu: 'Abrir menú',
        closeMenu: 'Cerrar menú',
      },
      search: {
        placeholder: 'Buscar dispositivos, incidentes o secciones...',
        shortPlaceholder: 'Buscar SOC...',
        all: 'Todo',
        devices: 'Dispositivos',
        incidents: 'Incidentes',
        sections: 'Secciones',
        noResults: 'Sin dispositivos, incidentes ni secciones coincidentes.',
        quickJump: 'Acceso rápido',
        deviceKindFirewall: 'Firewall',
        deviceKindSensor: 'Sensor EDR',
        deviceKindAsset: 'Activo',
        incidentKindActive: 'Incidente activo',
        incidentKindPlaybook: 'Playbook SOAR',
        incidentKindAlert: 'Evento',
        sectionKindTool: 'Utilidad',
        navigateHint: 'Enter para abrir · Esc para cerrar',
      },
      breadcrumb: {
        ariaLabel: 'Ruta de navegación del espacio de trabajo',
        backTo: 'Volver a',
        previousView: 'Regresar a',
        deepLinkContext: 'Seleccionado',
      },
    },
    hero: {
      kicker: 'Arquitectura Defensa Soberana · LPM OIV y SecNumCloud 3.2 · NIST FIPS 203/204 y ETSI QKD 014',
      headline: 'Ciberdefensa de Grado Militar para Infraestructuras Soberanas y Críticas',
      subheadline:
        'AegisCore ofrece seguridad endurecida de mando y control para enclaves de defensa, centros de datos soberanos, cables submarinos, redes energéticas y operadores regulados. Unifica firewalls multi-OS, microsegmentación ZTNA, auditorías hardware TPM 2.0 y firmware OOB masivo, enlaces ópticos ETSI GS QKD 014 y troncales post-cuánticas.',
      primaryCta: 'Abrir Consola de Mando',
      secondaryCta: 'Whitepapers y Glosario',
      imageCaptionTitle: 'Plano de Mando Soberano · Zero-Trust en 4 Dominios',
      imageCaptionBody:
        'Campus TI, Centros de Datos Spine-Leaf refrigerados por líquido (PUE 1,14), DMZ Industrial y celdas OT/ICS Purdue L0–L3.',
    },
    sections: {
      microsegKicker: 'Microsegmentación Zero-Trust en 4 Dominios',
      microsegTitle: 'Sin puntos ciegos entre TI corporativa, Centros de Datos soberanos y OT/ICS.',
      pqcKicker: 'Seguridad de Datos Post-Cuántica (NIST FIPS 203 / 204 / 205)',
      pqcTitle: 'Defensa contra captura diferida en tránsito, almacenamiento y archivos regulatorios.',
      complianceTitle: 'Controles técnicos nativos para NIST, NIS2, ANSSI, PCI-DSS v4.0.1 y DORA',
      greenDcKicker: 'Ingeniería de Centros de Datos Verdes · ISO/IEC 30134 y EU EED 2023/1791',
      greenDcTitle: 'Arquitectura de seguridad diseñada para reducir energía, refrigeración y residuos Scope 3.',
      edrKicker: 'EDR de Kernel y Orquestación Firewall Multi-OS',
      edrTitle: 'Forensia de memoria en menos de 2 ms integrada con contención perimetral y pruebas DORA.',
      researchKicker: 'Whitepapers, Blog de Ingeniería, Glosario y Fuentes Académicas',
      researchTitle: 'Publicaciones criptográficas, análisis normativos y bibliografía académica con ISBN.',
      investorsKicker: 'Pitch Pre-Semilla · Socios Piloto MVP e Inversores',
      investorsTitle: 'Startup pre-semilla sin clientes en producción ni inversores externos aún — MVP funcional listo para diligencia técnica.',
      contactKicker: 'Evaluación Técnica',
      contactTitle: 'Solicite una revisión de arquitectura PQC, cumplimiento DORA y microsegmentación.',
    },
    dora: {
      cardTitle: 'Tarjeta de Preparación ante Incidentes DORA (UE 2022/2554)',
      cardSubtitle: 'Consolida disponibilidad de flota, métricas de recuperación automatizada y pruebas periódicas Capítulo IV en un informe listo para auditoría.',
      compositeLabel: 'Preparación Compuesta',
      uptimePillar: 'Cap. II — Disponibilidad y Riesgo TIC',
      recoveryPillar: 'Cap. III — Recuperación Automática (RTO/RPO)',
      testingPillar: 'Cap. IV — Pruebas TLPT y Sandbox',
      exportButton: 'Exportar Informe DORA de Auditoría',
      exporting: 'Firmando informe...',
      exportedNotice: 'Certificación DORA Art. 5–27 firmada descargada con sello SLH-DSA-256f.',
    },
    greenDc: {
      title: 'Panel de Centro de Datos Verde y Eficiencia Energética',
      subtitle: 'PUE por activo, sobrecarga de refrigeración, huella de carbono y tendencias de potencia D3 según ISO/IEC 30134 y EU EED 2023/1791.',
      totalPower: 'Consumo Total',
      avgPue: 'PUE Ponderado',
      coolingOverhead: 'Sobrecarga Refrigeración',
      carbonFootprint: 'Carbono Scope 2 Diario',
      xdpEfficiency: 'Eficiencia eBPF XDP',
      exportBtn: 'Exportar Telemetría ISO 30134 JSON',
    },
    kpi: {
      title: 'Matriz de KPIs y KRIs de Ciberseguridad Empresarial',
      subtitle: 'Métricas operativas de detección, remediación, criptografía y resiliencia monitorizadas en TI, Datacenters y OT/ICS.',
    },
    knowledge: {
      title: 'Biblioteca Técnica: Whitepapers, Blog, Glosario y Bibliografía Académica',
      subtitle: 'Informes técnicos, artículos de ingeniería, glosario de seguridad y libros académicos con ISBN-13 verificados.',
      tabWhitePapers: 'Whitepapers',
      tabBlog: 'Blog Técnico',
      tabGlossary: 'Glosario',
      tabAcademic: 'Fuentes e ISBN',
      readArticle: 'Leer Publicación',
      downloadPaper: 'Descargar (.md)',
      copyCitation: 'Copiar Cita',
    },
    billing: {
      title: 'Licencias Empresariales, Pagos y Relación con Inversores',
      subtitle: 'Calculadora MVP de licencias (SEPA Instant, SWIFT, PCI SAQ-A), perfiles objetivo de socios piloto (0 clientes en producción) y estado pre-semilla (0 inversores externos).',
      investorsHeading: 'Estado Pre-Semilla y Pitch para Inversores (0 Inversores Externos)',
      customersHeading: 'Perfiles Objetivo para Pilotos MVP (0 Clientes en Producción)',
      checkoutHeading: 'Suscripción Empresarial y Liquidación Segura',
      submitOrder: 'Emitir Pedido y Recibo Verificado',
      verifyingOrder: 'Verificando pedido...',
    },
    telemetryDrawer: {
      streamTitle: 'Flujo de Kernel y Red en Tiempo Real',
      pause: 'Pausar',
      resume: 'Reanudar',
      densityLabel: 'Densidad Telemetría',
      densityChartTitle: 'Densidad Telemetría — Picos de Volumen 60s',
      gpuOffloadActive: 'Descarga DPI GPU',
      cpuFallback: 'Respaldo CPU',
      expand: 'Expandir',
      collapse: 'Contraer',
      gpuCardTitle: 'Descarga GPU de Anomalías en Flujo',
      switchToGpu: 'Cambiar a GPU',
      gpuActive: 'GPU Activa',
    },
    globalThreatIntel: {
      kicker: 'Inteligencia Global de Amenazas',
      heading: 'Top 3 CVE Emergentes e Impacto en Infraestructura Desplegada',
      syncFeed: 'Sincronizar',
      syncing: 'Sincronizando...',
      openFeed: 'Abrir Feed Threat Intel',
      fleetImpact: 'Impacto en Flota',
      remediationPlan: 'Plan de Remediación',
      hideRemediation: 'Ocultar Remediación',
      stageVirtualPatch: 'Preparar Parche Virtual',
      virtualPatchStaged: 'Parche Virtual Listo',
      gpuUseCasesTitle: 'Casos de Uso SOC GPU e IA Soberana',
      runContainment: 'Ejecutar Contención CVE Sincronizada',
    },
    gpuOps: {
      profilerTabLabel: '05. Perfilador de Rendimiento GPU',
      profilerKicker: 'Perfilador de Rendimiento GPU',
      profilerHeading: 'Prueba de Estrés Inferencia GPU y Fijación de Núcleos en Tiempo Real',
      startStressTest: 'Iniciar Estrés GPU',
      rerunStressTest: 'Repetir Estrés GPU',
      stopStressTest: 'Detener Prueba',
      reset: 'Reiniciar',
      exportJson: 'Exportar JSON',
      prioritySectionTitle: 'Prioridad Inferencia GPU Tiempo Real y Fijación de Núcleos Dedicados',
      fairShareQueue: 'Cola Equitativa',
      blackOpsPriority: 'Prioridad Tiempo Real BlackOps',
      pinAllCritical: 'Fijar Modelos Críticos',
      unpinAll: 'Liberar Todo',
      monitorKicker: 'Telemetría GPU Inferencia IA',
      monitorHeading: 'Uso GPU Tiempo Real, Latencia de Modelos y Mapa Térmico del Clúster',
      simulateBlackOpsSurge: 'Simular Pico BlackOps',
      triggerThreatSweep: 'Lanzar Escaneo Amenazas',
      coolingBoostOn: 'Refuerzo Térmico ON',
      coolingBoostOff: 'Refuerzo Térmico',
      liveStream: 'En Vivo',
      paused: 'Pausado',
      latencyChartTitle: 'Latencia Inferencia Modelos (ms) — Conductual y Escaneo Amenazas',
      loadChartTitle: 'Distribución Carga Inferencia IA 60s (%)',
      thermalHistoryTitle: 'Historial de Carga Térmica (°C) — Vigilancia por GPU',
      thermalHeatmapTitle: 'Mapa de Calor Térmico — Zonas de Núcleos GPU (32 Sensores)',
      thermalLogTitle: 'Registro en Tiempo Real de Umbrales Térmicos',
      perGpuTelemetryTitle: 'Cómputo, Temperatura y VRAM por GPU',
    },
    incidentControls: {
      copyToClipboard: 'Copiar al portapapeles',
      copyAll: 'Copiar todo',
      copied: 'Copiado',
      severityLevelLabel: 'Nivel de severidad',
      severityAll: 'Todos los incidentes',
      severityHighOnly: 'Solo amenazas de alta severidad',
      severityCriticalOnly: 'Solo amenazas críticas',
      severityMediumLow: 'Solo media y baja',
      resetFilters: 'Restablecer filtros',
    },
    predictiveOps: {
      exportSnapshot: 'Exportar Instantánea Predictiva',
      exportingSnapshot: 'Compilando...',
      snapshotExportedPrefix: 'Instantánea predictiva exportada',
      recalculateForecast: 'Recalcular Pronóstico Conductual',
      recalculating: 'Recalculando Trayectoria...',
      regionalHeatmapKicker: 'Matriz D3 Origen × Kill-Chain',
      regionalHeatmapTitle: 'Mapa de Calor de Distribución Regional de Amenazas',
      regionalHeatmapSubtitle: 'Mapea las regiones de origen de la telemetría entrante frente a las fases activas de la kill-chain MITRE ATT&CK mediante una matriz D3 y superposición geográfica.',
      allSeverities: 'Todas las severidades',
      highCriticalOnly: 'Alta y Crítica',
      activePhaseLegend: 'Fase Activa',
      projectedPhaseLegend: 'Siguiente Proyectada',
      geoOverlayTitle: 'Superposición Geográfica D3',
      selectedCellLabel: 'Clúster Seleccionado',
      sourceIpsLabel: 'IPs de Origen',
      mitreTechniquesLabel: 'Técnicas MITRE',
      intensityLabel: 'Índice Térmico',
      correlatedEventsLabel: 'Eventos',
      noCellEvents: 'No hay eventos de telemetría asignados a esta región y fase con el filtro activo.',
    },
  },
  ja: {
    nav: {
      architecture: 'アーキテクチャ',
      pqcCompliance: 'PQC・規制',
      greenDc: 'グリーンDC',
      research: '論文・用語',
      investorsBilling: '投資家',
      openConsole: 'SOCコンソール',
      website: '公式サイト',
      exportReport: 'レポート出力',
      threatSweep: '脅威スキャン',
    },
    landingNav: {
      cyberDefense: 'サイバー防衛',
      quantumCompliance: '耐量子・規制',
      infraAssurance: 'インフラ保証',
      cloudPartners: 'クラウド・協業',
      investorsLicensing: '投資家・ライセンス',
      inspectHardwareAudit: 'ハードウェア・SBOM監査',
      qkdFlowMatrix: 'QKD・フローマトリクス',
    },
    consoleNav: {
      groups: {
        operations: '運用・マップ',
        architectureZtna: '構成・ZTNA',
        defenseFleet: 'フリート防御',
        aiAutomation: 'AI・自動化',
        governanceInvestors: '規制・ESG・IR',
      },
      tabs: {
        overview: 'SOC概要',
        military_defense: '軍事防衛・OpenStack統制',
        cti_maps: 'CTI脅威マップ',
        infra_status: 'インフラ稼働 (衛星/光)',
        threat_intel: '脅威インテル',
        dark_web_intel: 'ダークウェブ脅威情報',
        zero_day_intel: 'ゼロデイ脅威インテル (KEV/CVE)',
        architecture: 'システム構成',
        topology: 'トポロジー',
        ztna: 'ゼロトラスト (ZTNA)',
        file_gateway: 'OT/IT PQCゲートウェイ',
        pqc_readiness: 'PQC対応度 (SP 800-227)',
        firewalls: 'マルチOSファイアウォール',
        edr: 'EDR / XDRセンサー',
        telemetry_matrix: 'サーフェスマトリクス',
        discovery: 'ネットワーク探索',
        lifecycle: '資産ライフサイクル',
        hardware_audit: '物理ハードウェア・SBOM監査',
        predictive: '予測AI',
        soar: 'AI SOAR',
        red_team: 'レッドチーム演習',
        sandbox: '仮想サンドボックス',
        training: 'モデル学習',
        dora_compliance: 'DORA CISOダッシュボード',
        nis2_recyf: 'NIS2・RéCyFガバナンス',
        siem_hub: 'SIEM連携ハブ (Splunk・QRadar・OSS)',
        telecom_carrier: '通信キャリアSOC (5G・LI)',
        legal_vault: '法的証拠保管庫',
        chain_of_custody: '証拠保全チェーン',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: '重要インフラ危機・SQL PITR',
        health: '稼働状況・DORA',
        green_dc: 'グリーンDC',
        knowledge: '研究・用語集',
        oss_sbom: 'OSSスタック (BSD·MIT·Apache)',
        billing: '投資家・ライセンス',
      },
      actions: {
        ruleSynthesizer: 'ルール合成',
        cloudSync: 'クラウド同期',
        synced: '同期済',
        signOut: 'サインアウト',
        collapseSidebar: 'サイドバーを畳む',
        expandSidebar: 'サイドバーを展開',
        analyzing: '解析中...',
        language: '言語',
        openMenu: 'メニューを開く',
        closeMenu: 'メニューを閉じる',
      },
      search: {
        placeholder: 'デバイス・インシデント・設定セクションを検索...',
        shortPlaceholder: 'SOC検索...',
        all: 'すべて',
        devices: 'デバイス',
        incidents: 'インシデント',
        sections: 'セクション',
        noResults: '一致するデバイス・インシデント・セクションがありません。',
        quickJump: 'クイックジャンプ',
        deviceKindFirewall: 'ファイアウォール',
        deviceKindSensor: 'EDRセンサー',
        deviceKindAsset: '資産',
        incidentKindActive: '進行中インシデント',
        incidentKindPlaybook: 'SOARプレイブック',
        incidentKindAlert: 'テレメトリ',
        sectionKindTool: 'ツール',
        navigateHint: 'Enterで移動 · Escで閉じる',
      },
      breadcrumb: {
        ariaLabel: 'ワークスペースのパンくずリスト',
        backTo: '戻る:',
        previousView: '前の画面:',
        deepLinkContext: '選択中',
      },
    },
    hero: {
      kicker: 'ソブリン防衛アーキテクチャ · LPM OIV & SecNumCloud 3.2 · NIST FIPS 203/204 & ETSI QKD 014',
      headline: 'ソブリン・重要インフラ向け軍事グレードの統合サイバー防衛',
      subheadline:
        'AegisCoreは防衛エンクレーブ、ソブリンデータセンター、海底光ファイバー回廊、電力網、規制事業者向けに堅牢な指揮統制セキュリティを提供します。マルチOSファイアウォール、ZTNAマイクロセグメンテーション、TPM 2.0ハードウェア・OOBファームウェア一括監査、ETSI GS QKD 014光鍵配送、耐量子暗号トランクを単一制御プレーンに統合。',
      primaryCta: 'ライブコマンドコンソールを起動',
      secondaryCta: 'ホワイトペーパー・用語集',
      imageCaptionTitle: 'ソブリン統合制御プレーン · 4領域ゼロトラスト',
      imageCaptionBody:
        '企業IT、液冷スパイン・リーフDC（PUE 1.14）、産業DMZ、Purdue L0–L3 OT/ICSセルを統合防御。',
    },
    sections: {
      microsegKicker: '4領域ゼロトラスト・マイクロセグメンテーション',
      microsegTitle: '企業IT、ソブリンDC、産業OT/ICSの間に死角を残さない。',
      pqcKicker: '耐量子データセキュリティ (NIST FIPS 203 / 204 / 205)',
      pqcTitle: '通信・保管・長期監査アーカイブを「今収集し後で解読」攻撃から保護。',
      complianceTitle: 'NIST・NIS2・ANSSI・PCI-DSS v4.0.1・DORA向けネイティブ技術統制',
      greenDcKicker: 'グリーンデータセンター工学 · ISO/IEC 30134 & EU EED 2023/1791',
      greenDcTitle: '消費電力・冷却オーバーヘッド・Scope 3廃棄を削減するセキュリティ設計。',
      edrKicker: 'カーネルEDR & マルチOSファイアウォール統合',
      edrTitle: '2ms未満のメモリフォレンジックを境界遮断とDORAレジリエンス試験へ直結。',
      researchKicker: 'ホワイトペーパー・技術ブログ・用語集・学術文献',
      researchTitle: '査読済み暗号工学、規制解説、検証済みISBN付き学術リファレンス。',
      investorsKicker: 'プレシードMVPピッチ · 初期デザインパートナー・投資家向け',
      investorsTitle: '外部投資家0社・商用顧客0社のプレシード期スタートアップ。技術デューデリジェンスとPoC検証のためのライブMVP。',
      contactKicker: '技術評価',
      contactTitle: 'PQC・DORA準拠・マイクロセグメンテーション構成レビューを予約。',
    },
    dora: {
      cardTitle: 'DORAインシデント即応スコアカード (EU 2022/2554)',
      cardSubtitle: '稼働率、自動復旧メトリクス、第4章定期テスト結果を監査対応レポートへ統合。',
      compositeLabel: '総合即応スコア',
      uptimePillar: '第2章 — 稼働率・ICTリスク',
      recoveryPillar: '第3章 — 自動復旧 (RTO/RPO)',
      testingPillar: '第4章 — 定期TLPT・サンドボックス試験',
      exportButton: '監査用DORAレポート出力',
      exporting: '署名生成中...',
      exportedNotice: 'SLH-DSA-256f署名付きDORA第5〜27条準拠レポートを出力しました。',
    },
    greenDc: {
      title: 'グリーンデータセンター電力・CO₂効率ダッシュボード',
      subtitle: '資産別PUE、冷却オーバーヘッド、炭素排出量、ISO/IEC 30134準拠のD3電力推移グラフ。',
      totalPower: '総施設電力',
      avgPue: '加重平均PUE',
      coolingOverhead: '冷却オーバーヘッド',
      carbonFootprint: '日次Scope 2排出',
      xdpEfficiency: 'eBPF XDP電力比',
      exportBtn: 'ISO 30134テレメトリJSON出力',
    },
    kpi: {
      title: 'エンタープライズ・サイバーセキュリティKPI/KRI統制マトリクス',
      subtitle: 'IT・データセンター・OT/ICS横断で検知・対処・暗号・レジリエンス指標を継続監視。',
    },
    knowledge: {
      title: 'リサーチライブラリ：ホワイトペーパー・技術ブログ・用語集・学術文献',
      subtitle: '技術論文、エンジニアリング記事、セキュリティ用語解説、検証済みISBN-13参考文献。',
      tabWhitePapers: 'ホワイトペーパー',
      tabBlog: '技術ブログ',
      tabGlossary: '用語集',
      tabAcademic: '参考文献・ISBN',
      readArticle: '全文を読む',
      downloadPaper: 'ダウンロード (.md)',
      copyCitation: '引用をコピー',
    },
    billing: {
      title: 'エンタープライズ課金・決済・IR（投資家情報）',
      subtitle: 'MVPライセンス試算（SEPA・SWIFT・PCI SAQ-A）、初期デザインパートナー対象プロファイル（商用顧客0社）、独立プレシード資本状況（外部投資家0社）。',
      investorsHeading: 'プレシード資本構成・投資家向けピッチ（外部投資家0社）',
      customersHeading: 'MVPパイロット対象セクター（商用顧客0社）',
      checkoutHeading: 'エンタープライズ契約・安全決済',
      submitOrder: '検証済み注文・領収書を発行',
      verifyingOrder: '注文を検証中...',
    },
    telemetryDrawer: {
      streamTitle: 'リアルタイム・カーネル＆フローストリーム',
      pause: '一時停止',
      resume: '再開',
      densityLabel: 'テレメトリ密度',
      densityChartTitle: 'テレメトリ密度 — 60秒イベント急増推移',
      gpuOffloadActive: 'GPU DPIオフロード',
      cpuFallback: 'CPUフォールバック',
      expand: '展開',
      collapse: '縮小',
      gpuCardTitle: 'GPUストリーム異常検知オフロード',
      switchToGpu: 'GPUへ切替',
      gpuActive: 'GPU稼働中',
    },
    globalThreatIntel: {
      kicker: 'グローバル脅威インテリジェンス',
      heading: '注目CVEトップ3と稼働インフラへの影響評価',
      syncFeed: 'フィード同期',
      syncing: '同期中...',
      openFeed: '脅威インテルを開く',
      fleetImpact: '稼働フリート影響',
      remediationPlan: '緩和策を表示',
      hideRemediation: '緩和策を隠す',
      stageVirtualPatch: '仮想パッチ準備',
      virtualPatchStaged: '仮想パッチ準備済',
      gpuUseCasesTitle: 'GPU高速化SOC・ソブリンAI防御ユースケース',
      runContainment: '同期CVE封じ込めを実行',
    },
    gpuOps: {
      profilerTabLabel: '05. コンピュート性能プロファイラ',
      profilerKicker: 'コンピュート性能プロファイラ',
      profilerHeading: '合成GPU推論ストレステスト＆リアルタイムコア優先ピン留め',
      startStressTest: 'GPUストレステスト開始',
      rerunStressTest: 'ストレステスト再実行',
      stopStressTest: 'テスト停止',
      reset: 'リセット',
      exportJson: 'JSON出力',
      prioritySectionTitle: 'リアルタイムGPU推論優先度＆専用コアピン留め',
      fairShareQueue: '公平共有キュー',
      blackOpsPriority: 'BlackOpsリアルタイム優先',
      pinAllCritical: '重要モデル一括ピン留め',
      unpinAll: '全解除',
      monitorKicker: 'AI推論GPUテレメトリ',
      monitorHeading: 'リアルタイムGPU稼働率・モデル推論レイテンシ・クラスタ温度マップ',
      simulateBlackOpsSurge: 'BlackOps急増シミュレート',
      triggerThreatSweep: '脅威スキャン起動',
      coolingBoostOn: '液冷ブーストON',
      coolingBoostOff: '液冷ブースト',
      liveStream: 'ライブ配信',
      paused: '一時停止',
      latencyChartTitle: 'モデル推論レイテンシ (ms) — 行動予測＆脅威スキャンエージェント',
      loadChartTitle: '60秒AI推論負荷内訳 (%)',
      thermalHistoryTitle: '熱負荷履歴 (°C) — GPU別リアルタイム監視',
      thermalHeatmapTitle: '熱分布ヒートマップ — ノードクラスタGPUコアゾーン (32センサー)',
      thermalLogTitle: 'リアルタイム温度しきい値イベントログ',
      perGpuTelemetryTitle: 'GPU別演算負荷・温度・VRAMテレメトリ',
    },
    incidentControls: {
      copyToClipboard: 'クリップボードにコピー',
      copyAll: 'すべてコピー',
      copied: 'コピー済み',
      severityLevelLabel: '重大度レベル',
      severityAll: 'すべてのインシデント',
      severityHighOnly: '高・緊急の脅威のみ',
      severityCriticalOnly: '緊急の脅威のみ',
      severityMediumLow: '中・低レベルのみ',
      resetFilters: 'フィルターをリセット',
    },
    predictiveOps: {
      exportSnapshot: '予測スナップショットを出力',
      exportingSnapshot: 'コンパイル中...',
      snapshotExportedPrefix: '予測スナップショットを出力しました',
      recalculateForecast: '行動予測を再計算',
      recalculating: '軌道を再計算中...',
      regionalHeatmapKicker: 'D3 キルチェーン発信源マトリクス',
      regionalHeatmapTitle: '地域別脅威分布ヒートマップ',
      regionalHeatmapSubtitle: '受信インシデントテレメトリの発信地域をアクティブなMITRE ATT&CKキルチェーン段階に色分けD3マトリクスと地理オーバーレイでマッピングします。',
      allSeverities: '全重大度',
      highCriticalOnly: '高・緊急のみ',
      activePhaseLegend: 'アクティブ段階',
      projectedPhaseLegend: '予測次段階',
      geoOverlayTitle: 'D3 色分け地理オーバーレイ',
      selectedCellLabel: '選択中クラスタ',
      sourceIpsLabel: '発信元IP',
      mitreTechniquesLabel: 'MITRE手法',
      intensityLabel: 'ヒート指数',
      correlatedEventsLabel: 'イベント数',
      noCellEvents: '現在のフィルター条件では、この地域とキルチェーン段階に該当するイベントはありません。',
    },
  },
};

const STORAGE_KEY = 'aegiscore_lang';

interface I18nContextValue {
  lang: LanguageCode;
  setLang: (code: LanguageCode) => void;
  t: TranslationDictionary;
}

const I18nContext = createContext<I18nContextValue>({
  lang: 'en',
  setLang: () => {},
  t: TRANSLATIONS.en,
});

function readInitialLanguage(): LanguageCode {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY) as LanguageCode | null;
    if (saved && saved in TRANSLATIONS) return saved;
  } catch {
    // Ignore storage access errors in restricted iframes
  }
  return 'en';
}

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<LanguageCode>(readInitialLanguage);

  const setLang = (code: LanguageCode) => {
    setLangState(code);
    try {
      window.localStorage.setItem(STORAGE_KEY, code);
    } catch {
      // Ignore storage access errors
    }
  };

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = lang;
    }
  }, [lang]);

  return React.createElement(
    I18nContext.Provider,
    { value: { lang, setLang, t: TRANSLATIONS[lang] } },
    children
  );
};

export const useI18n = () => useContext(I18nContext);
