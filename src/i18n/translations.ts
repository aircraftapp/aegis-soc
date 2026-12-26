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
      full_circle_epc: string;
      topology: string;
      routing_protocols: string;
      ztna: string;
      zero_trust_agents: string;
      pam_microseg_hub: string;
      rbac_abac: string;
      file_gateway: string;
      pqc_readiness: string;
      vpn_pqc: string;
      pqc_tunnel_monitor: string;
      firewalls: string;
      multi_os_lab: string;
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
      grc_eu_nasscom: string;
      banking_ops: string;
      dora_compliance: string;
      nis2_recyf: string;
      security_policy_ops: string;
      cyber_insurance: string;
      anssi_backup: string;
      siem_hub: string;
      telecom_carrier: string;
      legal_vault: string;
      uspto_ip_office: string;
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
  siemForwarding: {
    hubKicker: string;
    hubTitle: string;
    hubSubtitle: string;
    tlsMtlsSectionTitle: string;
    tlsVersionLabel: string;
    cipherSuiteLabel: string;
    clientCertCnLabel: string;
    caFingerprintLabel: string;
    mtlsEnforcedLabel: string;
    ocspStaplingLabel: string;
    syslogMirrorLabel: string;
    startRealTime: string;
    streamingActive: string;
    forwardBatch: string;
    forwarding: string;
    testDestination: string;
    testing: string;
    exportRsyslogMtls: string;
    n8nKicker: string;
    n8nTitle: string;
    n8nSubtitle: string;
    n8nWebhookUrlLabel: string;
    n8nTriggerModeLabel: string;
    n8nHmacSigningLabel: string;
    n8nMtlsClientAuthLabel: string;
    n8nDispatchNow: string;
    n8nDispatching: string;
    n8nExportWorkflow: string;
    n8nAutoTrigger: string;
    n8nAutoActive: string;
    n8nPipelineTitle: string;
    n8nFanoutTargets: string;
  };
  asnGeofencing: {
    tabLabel: string;
    kicker: string;
    title: string;
    subtitle: string;
    pushToFleet: string;
    pushing: string;
    triggerN8nAlert: string;
    addRuleButton: string;
    regionEasternEurope: string;
    regionSoutheastAsia: string;
    regionAllBlocked: string;
    statusEnforcing: string;
    statusPaused: string;
    activeRulesMetric: string;
    blockedAsnsMetric: string;
    coveredPrefixesMetric: string;
    enforcementTargetMetric: string;
    multiOsSynthesisTitle: string;
    ruleNamePlaceholder: string;
    asnInputPlaceholder: string;
    saveRule: string;
    cancel: string;
    autoBlockEngineTitle: string;
    runAutoBlockProbe: string;
    exportBriefingPdf: string;
  };
  ebpfBsdHub: {
    tabLabel: string;
    kicker: string;
    title: string;
    subtitle: string;
    subTabEbpf: string;
    subTabOsMatrix: string;
    subTabReplacement: string;
    subTabConfigLab: string;
    kpiEbpfDrop: string;
    kpiOpenBgpd: string;
    kpiHaFailover: string;
    kpiTcoSavings: string;
    pipelineTitle: string;
    pipelineSubtitle: string;
    stage1Name: string;
    stage1Desc: string;
    stage2Name: string;
    stage2Desc: string;
    stage3Name: string;
    stage3Desc: string;
    stage4Name: string;
    stage4Desc: string;
    benchmarkTitle: string;
    benchmarkSubtitle: string;
    benchSynFlood: string;
    benchSynSummary: string;
    benchUdpAmp: string;
    benchUdpSummary: string;
    benchMalformed: string;
    benchMalformedSummary: string;
    benchL7Syscall: string;
    benchL7Summary: string;
    osUbuntuRole: string;
    osUbuntuS1: string;
    osUbuntuS2: string;
    osUbuntuS3: string;
    osDebianRole: string;
    osDebianS1: string;
    osDebianS2: string;
    osDebianS3: string;
    osOpenBsdRole: string;
    osOpenBsdS1: string;
    osOpenBsdS2: string;
    osOpenBsdS3: string;
    osFreeBsdRole: string;
    osFreeBsdS1: string;
    osFreeBsdS2: string;
    osFreeBsdS3: string;
    replacesLabel: string;
    fieldDataplane: string;
    fieldRouting: string;
    fieldHa: string;
    fieldSecurity: string;
    keyStrengthsTitle: string;
    replacementMatrixTitle: string;
    colCommercial: string;
    colCategory: string;
    colReplacement: string;
    colAdvantages: string;
    colSavings: string;
    catEdgeRouter: string;
    catCarrierFw: string;
    catNgfw: string;
    catPerimeterHa: string;
    catDdosScrubber: string;
    catIxpRs: string;
    repCiscoWhy: string;
    repJuniperWhy: string;
    repPaloAltoWhy: string;
    repFortinetWhy: string;
    repDdosWhy: string;
    repIxpWhy: string;
    tcoCalculatorTitle: string;
    tcoCommercialTotal: string;
    tcoOssTotal: string;
    tcoNetSavings: string;
    configLabTitle: string;
    referencesTitle: string;
  };
  threatCard: {
    expandForensics: string;
    collapseForensics: string;
    forensicNotesTitle: string;
    firstSeenLabel: string;
    lastUpdatedLabel: string;
    coordinatesLabel: string;
    targetSectorLabel: string;
    attributionLabel: string;
    allCvesLabel: string;
    containmentHintLabel: string;
    shareJson: string;
    sharedJson: string;
    blockIoc: string;
    blocked: string;
    updatedTag: string;
    confidenceSuffix: string;
    asNumberLabel: string;
    originCountryLabel: string;
    inspectBtn: string;
    shareJsonTooltip: string;
    filterByPrefix: string;
    unattributedAsn: string;
    quickSearchPlaceholder: string;
    severityAll: string;
    severityCritHigh: string;
    severityCritical: string;
    severityHigh: string;
    severityMedium: string;
    asnAll: string;
    asnHighRiskOnly: string;
    countrySortLabel: string;
    severitySortLabel: string;
    telemetryFingerprintLabel: string;
    triTeamAlignmentTitle: string;
    redTeamActionLabel: string;
    blueTeamActionLabel: string;
    purpleTeamActionLabel: string;
    syncTeamsBtn: string;
    teamsSyncedBtn: string;
    broadcastTeamsBtn: string;
    autoSyncTeamsLabel: string;
    triTeamStatusPending: string;
    triTeamStatusEmulated: string;
    triTeamStatusContained: string;
    triTeamStatusVerified: string;
    triTeamLiveCountLabel: string;
    frameworkCrosswalkTitle: string;
    mitreMatrixLabel: string;
    nistCsfLabel: string;
    nist80053Label: string;
    ebiosRmLabel: string;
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
        full_circle_epc: 'Full-Circle EPC (360°)',
        topology: 'Network Topology',
        routing_protocols: 'ECMP, IS-IS & Routing',
        ztna: 'Zero Trust (ZTNA)',
        zero_trust_agents: 'Zero Trust Agents',
        pam_microseg_hub: 'PAM & Micro-Seg Hub',
        rbac_abac: 'RBAC & ABAC Policy',
        file_gateway: 'OT/IT PQC Gateway',
        pqc_readiness: 'PQC Readiness (SP 800-227)',
        vpn_pqc: 'OSS VPN & PQC Tunnels',
        pqc_tunnel_monitor: 'PQC Tunnel Monitor',
        firewalls: 'Multi-OS Firewalls',
        multi_os_lab: 'Multi-OS Kernel Lab',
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
        grc_eu_nasscom: 'GRC · EU & NASSCOM Hub',
        banking_ops: 'Central Bank & Banking SOC',
        dora_compliance: 'DORA CISO Dashboard',
        nis2_recyf: 'NIS2 & RéCyF SI Hub',
        security_policy_ops: 'Security Policy, Controls & MCO',
        cyber_insurance: 'Cyber Insurance & Assurance',
        anssi_backup: 'ANSSI Backup & Restore (Atempo)',
        siem_hub: 'SIEM Hub (Splunk · QRadar · OSS)',
        telecom_carrier: 'Telecom Carrier SOC (5G · LI)',
        legal_vault: 'Legal Evidence Vault',
        uspto_ip_office: 'USPTO IP & Patent Office',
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
      kicker: 'SecNumCloud 3.2 · NIST FIPS 203/204 · NIS2 & DORA Sovereign Control Plane',
      headline: 'Deterministic Cyber Defense for Sovereign & Critical Infrastructure',
      subheadline:
        'Unify 15,000+ multi-OS firewalls with pre-flight dry-run policy simulation, Open-Source HSM (Nitrokey NetHSM / CrypTech) ML-DSA-65 cryptographic provenance, four-eyes RBAC/ABAC/PAM governance, and a 20-flow verified compliance matrix—inside one European command console.',
      primaryCta: 'Launch Live Console',
      secondaryCta: 'Open 10-Slide Board Deck',
      imageCaptionTitle: 'Sovereign Command Plane · Pre-Flight Dry-Run & Hardware Root of Trust',
      imageCaptionBody:
        'Validate multi-OS firewall rules before commit, audit Open-Source HSM (NetHSM / CrypTech) ML-DSA-65 chains, and enforce IT/DMZ/OT Purdue microsegmentation.',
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
    siemForwarding: {
      hubKicker: 'Unified SIEM Connectors, TLS/mTLS Syslog & n8n SOAR',
      hubTitle: 'Splunk HEC, IBM QRadar mTLS Syslog, n8n & Open-Source SIEM Hub',
      hubSubtitle: 'Forward real-time multi-OS firewall, EDR, and ASN geofencing telemetry over TLS 1.3 with mutual certificate authentication (mTLS) to Splunk HEC, IBM QRadar, and automated n8n workflows.',
      tlsMtlsSectionTitle: 'TLS 1.3 Encryption & Mutual Certificate Authentication (mTLS)',
      tlsVersionLabel: 'TLS Protocol',
      cipherSuiteLabel: 'Cipher Suite',
      clientCertCnLabel: 'Client Cert CN',
      caFingerprintLabel: 'Root CA SHA-256 Pin',
      mtlsEnforcedLabel: 'Mutual TLS (mTLS Client Cert)',
      ocspStaplingLabel: 'OCSP / CRL Pinning',
      syslogMirrorLabel: 'RFC 5425 TLS 6514 Mirror',
      startRealTime: 'Start Real-Time',
      streamingActive: 'Streaming',
      forwardBatch: 'Forward Batch',
      forwarding: 'Forwarding...',
      testDestination: 'Test mTLS & Push',
      testing: 'Verifying...',
      exportRsyslogMtls: 'rsyslog-mtls.conf',
      n8nKicker: 'n8n SOAR Automation · TLS 1.3 + mTLS + HMAC-SHA-256',
      n8nTitle: 'n8n Real-Time SIEM Fan-Out & Firewall Orchestration',
      n8nSubtitle: 'Route high-severity SIEM alerts and ASN geofencing blocks through an importable n8n workflow to enrich IOCs, fan out to Splunk HEC and QRadar, and trigger instant containment.',
      n8nWebhookUrlLabel: 'n8n HTTPS Webhook URL',
      n8nTriggerModeLabel: 'Workflow Trigger Mode',
      n8nHmacSigningLabel: 'HMAC-SHA-256 Header Signing',
      n8nMtlsClientAuthLabel: 'mTLS Client Certificate',
      n8nDispatchNow: 'Dispatch to n8n',
      n8nDispatching: 'Dispatching...',
      n8nExportWorkflow: 'Export n8n Workflow (.json)',
      n8nAutoTrigger: 'Auto-Trigger',
      n8nAutoActive: 'Live Trigger (15s)',
      n8nPipelineTitle: 'Live n8n Execution Graph',
      n8nFanoutTargets: 'Active Fan-Out Nodes',
    },
    asnGeofencing: {
      tabLabel: 'ASN Geofencing',
      kicker: 'Autonomous System Perimeter Defense · BGP RTBH & Multi-OS Enforcement',
      title: 'Regional ASN Geofencing & High-Risk Autonomous System Blocking',
      subtitle: 'Enforce deterministic ingress and egress blocks against high-risk autonomous systems originating from Eastern Europe and Southeast Asia across OpenBSD PF, Linux nftables/eBPF, BGP route-maps, and n8n/SIEM pipelines.',
      pushToFleet: 'Push Policy to Firewall Fleet',
      pushing: 'Syncing Fleet...',
      triggerN8nAlert: 'Trigger n8n + SIEM Alert',
      addRuleButton: 'Add ASN Geofence Rule',
      regionEasternEurope: 'Eastern Europe',
      regionSoutheastAsia: 'Southeast Asia',
      regionAllBlocked: 'All Regions',
      statusEnforcing: 'Enforcing',
      statusPaused: 'Paused',
      activeRulesMetric: 'Active Geofence Rules',
      blockedAsnsMetric: 'Blocked High-Risk ASNs',
      coveredPrefixesMetric: 'Enforced CIDR Prefixes',
      enforcementTargetMetric: 'Multi-OS Fleet Targets',
      multiOsSynthesisTitle: 'Synthesized Multi-OS & BGP Enforcement Policy',
      ruleNamePlaceholder: 'Rule name (e.g. Block Offshore Proxy ASNs)',
      asnInputPlaceholder: 'ASNs comma-separated (e.g. AS49505, AS131445)',
      saveRule: 'Activate Rule',
      cancel: 'Cancel',
      autoBlockEngineTitle: 'Advanced Automated Blocking Engine (GEO-ASN-EE-SEA-AUTO-01)',
      runAutoBlockProbe: 'Run Auto-Block Traffic Probe',
      exportBriefingPdf: 'Export Vector PDF',
    },
    ebpfBsdHub: {
      tabLabel: 'eBPF · BSD · OpenBGPd',
      kicker: 'Open-Source Sovereign Firewall & Router Architecture · Zero Vendor Lock-In',
      title: 'eBPF/XDP, Linux (Ubuntu & Debian), OpenBSD (PF & OpenBGPd) & FreeBSD Replacement Hub',
      subtitle: 'Replace proprietary commercial firewalls and carrier routers (Cisco, Juniper, Palo Alto, Fortinet, Check Point) with line-rate Linux eBPF/XDP, OpenBSD PF + OpenBGPd + rpki-client + CARP, and FreeBSD netmap + IPFW/BIRD2.',
      subTabEbpf: 'eBPF / XDP Defense',
      subTabOsMatrix: 'OS Architecture Matrix',
      subTabReplacement: 'Commercial Replacements & TCO',
      subTabConfigLab: 'Production Config Lab',
      kpiEbpfDrop: 'eBPF / XDP Drop Rate / Core',
      kpiOpenBgpd: 'OpenBGPd Native RPKI ROV',
      kpiHaFailover: 'Stateful HA Failover',
      kpiTcoSavings: '5-Year TCO Reduction',
      pipelineTitle: '4-Layer Linux eBPF / XDP Security & DDoS Pipeline',
      pipelineSubtitle: 'Executes verifier-checked bytecode inside the NIC driver before kernel sk_buff allocation.',
      stage1Name: 'Line-Rate NIC Driver Drop (Native / Offloaded XDP)',
      stage1Desc: 'Drops volumetric SYN/UDP floods, spoofed bogons, and high-risk regional ASN CIDRs via O(1) BPF LPM Trie maps directly in the NIC RX ring before any kernel memory allocation.',
      stage2Name: 'Stateful Inspection & NAT (eBPF TC + nftables)',
      stage2Desc: 'Clean traffic passing XDP enters atomic nftables sets and eBPF Traffic Control hooks for stateful TCP/UDP inspection, CGNAT, and dynamic rate limiting.',
      stage3Name: 'Workload Zero-Trust & Kernel LSM (Cilium + Tetragon)',
      stage3Desc: 'Replaces kube-proxy and iptables with identity-based L3–L7 eBPF microsegmentation and real-time kernel syscall enforcement without userspace context-switching.',
      stage4Name: 'Zero-Copy IDS/IPS & FlowSpec (AF_XDP + Suricata)',
      stage4Desc: 'Streams suspicious flows zero-copy via AF_XDP into Suricata while vetted elephant flows bypass CPU inspection via eBPF flow tables and trigger BGP FlowSpec/RTBH.',
      benchmarkTitle: 'DDoS & Packet-Rate Survival Benchmarks',
      benchmarkSubtitle: 'Throughput retained under active flood across Native eBPF/XDP vs. nftables vs. legacy iptables.',
      benchSynFlood: 'TCP SYN Flood',
      benchSynSummary: 'Under heavy SYN floods, nftables stateful tracking drops ~33% legitimate throughput due to sk_buff & conntrack pressure, while native eBPF/XDP retains ~95% throughput.',
      benchUdpAmp: 'UDP Amplification',
      benchUdpSummary: 'XDP_DROP inside the NIC driver discards 26–40 Mpps per core before SoftIRQ or memory allocation, preventing CPU starvation on Ubuntu/Debian edge nodes.',
      benchMalformed: 'Geo-ASN / Bogon Flood',
      benchMalformedSummary: 'BPF_MAP_TYPE_LPM_TRIE performs O(1) CIDR prefix lookups for blocked Eastern Europe & Southeast Asia ASNs at line rate with sub-5% CPU overhead.',
      benchL7Syscall: 'L7 Container / Syscall',
      benchL7Summary: 'Traditional L3/L4 firewalls have zero visibility into process execve or privilege escalation; Cilium + Tetragon eBPF LSM blocks exploits directly inside the kernel.',
      osUbuntuRole: 'Hyperscale Cloud-Native Edge, Kubernetes Zero-Trust & 100GbE eBPF/XDP DDoS Scrubbing',
      osUbuntuS1: 'Latest HWE Linux 6.8+ kernels with mature Native/Offloaded XDP driver support (Intel ice/ixgbe, Mellanox mlx5).',
      osUbuntuS2: 'First-class Cilium, Tetragon, FRRouting, BIRD 2, and Suricata AF_XDP packaging with 10-year ESM security patching.',
      osUbuntuS3: 'Ideal replacement for Palo Alto PAN-OS, Cisco Firepower, and hardware DDoS scrubbers on white-box x86_64/ARM64.',
      osDebianRole: 'Minimal Hardened Carrier WAN Router, Sovereign Appliance & VyOS Foundation',
      osDebianS1: 'Reproducible builds, minimal attack surface, rock-solid ABI stability, and zero commercial telemetry bloat.',
      osDebianS2: 'Powers VyOS and carrier FRRouting/BIRD2 routers with atomic nftables sets, xdp-tools, and sub-50ms BFD failover.',
      osDebianS3: 'Ideal replacement for Cisco ASR/IOS-XE WAN edge routers and proprietary branch SD-WAN appliances.',
      osOpenBsdRole: 'Ultra-Hardened Sovereign Internet Border Router, Stateful HA Firewall & IXP Route Server',
      osOpenBsdS1: 'Base-integrated PF, OpenBGPd, rpki-client, OpenOSPFD, CARP, pfsync, relayd, and iked audited as one cohesive system.',
      osOpenBsdS2: 'Privilege-separated daemons constrained by pledge(2) and unveil(2) drastically shrink remote exploit blast radius.',
      osOpenBsdS3: 'Clean plain-text /etc/pf.conf & /etc/bgpd.conf replace Cisco/Fortinet/Check Point with GitOps auditability.',
      osFreeBsdRole: '100GbE Multi-Core Carrier Router, High-Throughput CGNAT & Virtualized VNET Firewall',
      osFreeBsdS1: 'SMP-scaled PF & IPFW/dummynet plus netmap zero-copy I/O (14.88+ Mpps) deliver extreme multi-core forwarding throughput.',
      osFreeBsdS2: 'VNET jails isolate multi-tenant routing tables with ZFS boot environments for instant atomic upgrades & rollbacks.',
      osFreeBsdS3: 'Foundation of BSDRP and OPNsense; replaces Juniper MX/SRX carrier routers and licensed 40–100GbE UTM appliances.',
      replacesLabel: 'Replaces',
      fieldDataplane: 'Kernel Dataplane & Firewall',
      fieldRouting: 'Routing & RPKI Stack',
      fieldHa: 'High Availability & Failover',
      fieldSecurity: 'Hardening & Isolation',
      keyStrengthsTitle: 'Why Engineering Teams Choose This Platform',
      replacementMatrixTitle: 'Commercial Firewall & Router Replacement Blueprints',
      colCommercial: 'Commercial Appliance',
      colCategory: 'Role',
      colReplacement: 'Open-Source Replacement Stack',
      colAdvantages: 'Architectural & Security Advantage',
      colSavings: '5-Yr Savings',
      catEdgeRouter: 'BGP Edge Router',
      catCarrierFw: 'Carrier Border / CGNAT',
      catNgfw: 'Enterprise NGFW / IPS',
      catPerimeterHa: 'Stateful Perimeter HA',
      catDdosScrubber: 'DDoS Scrubbing Appliance',
      catIxpRs: 'IXP Route Server',
      repCiscoWhy: 'Eliminates per-port/throughput licenses; native rpki-client ROV + privilege-separated OpenBGPd or FRR ECMP/IS-IS.',
      repJuniperWhy: 'FreeBSD netmap + SMP PF/IPFW + BIRD2 achieves 40–100GbE forwarding on commodity Xeon/EPYC servers with ZFS rollback.',
      repPaloAltoWhy: 'Native eBPF/XDP + nftables + Suricata AF_XDP + Cilium Tetragon delivers line-rate L3–L7 & kernel syscall defense without subscription lock-in.',
      repFortinetWhy: 'Audited OpenBSD PF + CARP/pfsync eliminates closed-source SSL-VPN CVEs while delivering sub-15ms stateful failover.',
      repDdosWhy: 'XDP_DROP in Intel E810 / ConnectX-6 NIC rings discards 26–40 Mpps/core with automated BGP FlowSpec (RFC 8955) signaling.',
      repIxpWhy: 'OpenBGPd + rpki-client + bgplgd (or BIRD 2) powers major European IXPs with millisecond RPKI invalid filtering.',
      tcoCalculatorTitle: '5-Year Commercial vs. Open-Source Hardware + Ops TCO Calculator',
      tcoCommercialTotal: 'Commercial 5-Yr Total (CapEx + Licenses)',
      tcoOssTotal: 'Open-Source 5-Yr Total (White-Box + Ops)',
      tcoNetSavings: 'Net 5-Year Capital Preserved',
      configLabTitle: 'Copy-Ready Production Configuration Lab',
      referencesTitle: 'RFC Standards, Academic DOIs & Books',
    },
    threatCard: {
      expandForensics: 'Forensic Notes',
      collapseForensics: 'Hide Forensics',
      forensicNotesTitle: 'Forensic IOC Telemetry Notes',
      firstSeenLabel: 'First Seen (UTC)',
      lastUpdatedLabel: 'Last Updated',
      coordinatesLabel: 'Geo / Theater',
      targetSectorLabel: 'Target Sector',
      attributionLabel: 'Attribution Basis',
      allCvesLabel: 'Linked CVEs',
      containmentHintLabel: 'Perimeter & SIEM Triage',
      shareJson: 'Share JSON',
      sharedJson: 'JSON Exported',
      blockIoc: 'Block IOC',
      blocked: 'Blocked',
      updatedTag: 'UPDATED',
      confidenceSuffix: '% conf',
      asNumberLabel: 'AS Number',
      originCountryLabel: 'Origin Country',
      inspectBtn: 'Inspect',
      shareJsonTooltip: 'Export this threat card as a formatted JSON summary',
      filterByPrefix: 'Filter feed by',
      unattributedAsn: 'Unattributed ASN',
      quickSearchPlaceholder: 'Quick-filter by AS Number (e.g. AS49505) or Country (e.g. Russia, VN, CN)...',
      severityAll: 'Severity: All',
      severityCritHigh: 'Critical + High Risk',
      severityCritical: 'Critical Only',
      severityHigh: 'High Only',
      severityMedium: 'Medium Only',
      asnAll: 'ASN Geofence: All ASNs',
      asnHighRiskOnly: 'High-Risk EE / SEA ASNs Only',
      countrySortLabel: 'Country',
      severitySortLabel: 'Severity',
      telemetryFingerprintLabel: 'Forensic Fingerprint',
      triTeamAlignmentTitle: 'Red · Blue · Purple Team Live Alignment',
      redTeamActionLabel: 'Red Team Emulation',
      blueTeamActionLabel: 'Blue Team Detection & Drop',
      purpleTeamActionLabel: 'Purple Team Gap Validation',
      syncTeamsBtn: 'Sync Red / Blue / Purple',
      teamsSyncedBtn: 'Synced to All 3 Teams',
      broadcastTeamsBtn: 'Sync Filtered to R/B/P Teams',
      autoSyncTeamsLabel: 'Auto-Sync High-Sev to R/B/P',
      triTeamStatusPending: 'QUEUED',
      triTeamStatusEmulated: 'EMULATED',
      triTeamStatusContained: 'CONTAINED',
      triTeamStatusVerified: 'GAP CLOSED',
      triTeamLiveCountLabel: 'briefs live across Red · Blue · Purple',
      frameworkCrosswalkTitle: 'MITRE ATT&CK × NIST CSF 2.0 × SP 800-53 × EBIOS-RM',
      mitreMatrixLabel: 'MITRE Matrix',
      nistCsfLabel: 'NIST CSF 2.0',
      nist80053Label: 'NIST SP 800-53',
      ebiosRmLabel: 'ANSSI EBIOS-RM',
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
        full_circle_epc: 'EPC Cycle Complet (360°)',
        topology: 'Topologie Réseau',
        routing_protocols: 'ECMP, IS-IS & Routage',
        ztna: 'Zero Trust (ZTNA)',
        zero_trust_agents: 'Agents Zero Trust',
        pam_microseg_hub: 'Hub PAM & Micro-Seg',
        rbac_abac: 'Gouvernance RBAC & ABAC',
        file_gateway: 'Passerelle PQC OT/IT',
        pqc_readiness: 'Maturité PQC (SP 800-227)',
        vpn_pqc: 'VPN Open-Source & PQC',
        pqc_tunnel_monitor: 'Moniteur Tunnels PQC',
        firewalls: 'Pare-feux Multi-OS',
        multi_os_lab: 'Labo Noyaux Multi-OS',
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
        grc_eu_nasscom: 'GRC · Gouvernance UE & NASSCOM',
        banking_ops: 'SOC Banques Centrales & Banques',
        dora_compliance: 'Tableau CISO DORA',
        nis2_recyf: 'NIS2, RéCyF & Audit SI',
        security_policy_ops: 'PSSI, Contrôles N1, MCO & Audits',
        cyber_insurance: 'Cyber-Assurance & Souscription',
        anssi_backup: 'Sauvegarde ANSSI & Atempo',
        siem_hub: 'Hub SIEM (Splunk · QRadar · OSS)',
        telecom_carrier: 'SOC Opérateur Télécom (5G · LI)',
        legal_vault: 'Coffre Preuves Légales',
        uspto_ip_office: 'USPTO Brevets & PI (US)',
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
      kicker: 'SecNumCloud 3.2 · NIST FIPS 203/204 · Plan de Commande Souverain NIS2 & DORA',
      headline: 'Cyberdéfense Déterministe pour Infrastructures Souveraines et Critiques',
      subheadline:
        'Unifiez 15 000+ pare-feux multi-OS avec simulation dry-run avant mise en production, provenance cryptographique Open-Source HSM (Nitrokey NetHSM / CrypTech) ML-DSA-65, gouvernance RBAC/ABAC/PAM à quatre yeux et matrice vérifiée de 13 flux dans une seule console européenne.',
      primaryCta: 'Ouvrir la Console SOC',
      secondaryCta: 'Présentation Direction (10 Slides)',
      imageCaptionTitle: 'Plan de Commande Souverain · Simulation Dry-Run & Racine Matérielle HSM-7',
      imageCaptionBody:
        'Validez chaque règle pare-feu avant déploiement, auditez les chaînes ML-DSA-65 et isolez vos zones IT, DMZ et OT Purdue.',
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
      copyToClipboard: 'Copier dans le presse-papiers',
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
    siemForwarding: {
      hubKicker: 'Connecteurs SIEM Unifiés, Syslog TLS/mTLS & SOAR n8n',
      hubTitle: 'Hub SIEM Splunk HEC, IBM QRadar Syslog mTLS, n8n & Open Source',
      hubSubtitle: 'Transférez en temps réel la télémétrie pare-feu multi-OS, EDR et géorepérage ASN via TLS 1.3 avec authentification mutuelle par certificat (mTLS) vers Splunk HEC, IBM QRadar et les workflows n8n.',
      tlsMtlsSectionTitle: 'Chiffrement TLS 1.3 & Authentification Mutuelle par Certificat (mTLS)',
      tlsVersionLabel: 'Protocole TLS',
      cipherSuiteLabel: 'Suite Cryptographique',
      clientCertCnLabel: 'CN Certificat Client',
      caFingerprintLabel: 'Empreinte CA SHA-256',
      mtlsEnforcedLabel: 'TLS Mutuel (Certificat Client mTLS)',
      ocspStaplingLabel: 'Épinglage OCSP / CRL',
      syslogMirrorLabel: 'Miroir Syslog RFC 5425 TLS 6514',
      startRealTime: 'Démarrer Temps Réel',
      streamingActive: 'Flux Actif',
      forwardBatch: 'Envoyer le Lot',
      forwarding: 'Envoi en cours...',
      testDestination: 'Tester mTLS & Envoyer',
      testing: 'Vérification...',
      exportRsyslogMtls: 'rsyslog-mtls.conf',
      n8nKicker: 'Automatisation SOAR n8n · TLS 1.3 + mTLS + HMAC-SHA-256',
      n8nTitle: 'Orchestration Temps Réel n8n, Fan-Out SIEM & Pare-feu',
      n8nSubtitle: 'Acheminez les alertes SIEM critiques et les blocages ASN via un workflow n8n importable pour enrichir les IOC, diffuser vers Splunk HEC et QRadar, et déclencher le confinement.',
      n8nWebhookUrlLabel: 'URL Webhook HTTPS n8n',
      n8nTriggerModeLabel: 'Mode de Déclenchement',
      n8nHmacSigningLabel: 'Signature En-tête HMAC-SHA-256',
      n8nMtlsClientAuthLabel: 'Certificat Client mTLS',
      n8nDispatchNow: 'Déclencher n8n',
      n8nDispatching: 'Exécution...',
      n8nExportWorkflow: 'Exporter Workflow n8n (.json)',
      n8nAutoTrigger: 'Auto-Déclencheur',
      n8nAutoActive: 'Déclencheur Actif (15s)',
      n8nPipelineTitle: 'Graphe d’Exécution n8n en Direct',
      n8nFanoutTargets: 'Nœuds de Diffusion Actifs',
    },
    asnGeofencing: {
      tabLabel: 'Géorepérage ASN',
      kicker: 'Défense Périmétrique par Système Autonome · BGP RTBH & Multi-OS',
      title: 'Géorepérage ASN Régional & Blocage des Systèmes Autonomes à Haut Risque',
      subtitle: 'Appliquez des blocages déterministes entrants et sortants contre les systèmes autonomes à haut risque d’Europe de l’Est et d’Asie du Sud-Est sur OpenBSD PF, Linux nftables/eBPF, BGP et n8n/SIEM.',
      pushToFleet: 'Déployer sur la Flotte Pare-feu',
      pushing: 'Synchronisation...',
      triggerN8nAlert: 'Déclencher Alerte n8n + SIEM',
      addRuleButton: 'Ajouter Règle ASN',
      regionEasternEurope: 'Europe de l’Est',
      regionSoutheastAsia: 'Asie du Sud-Est',
      regionAllBlocked: 'Toutes Régions',
      statusEnforcing: 'Actif',
      statusPaused: 'En Pause',
      activeRulesMetric: 'Règles de Géorepérage Actives',
      blockedAsnsMetric: 'ASN à Haut Risque Bloqués',
      coveredPrefixesMetric: 'Préfixes CIDR Appliqués',
      enforcementTargetMetric: 'Pare-feu Multi-OS Ciblés',
      multiOsSynthesisTitle: 'Politique Multi-OS & BGP Synthétisée',
      ruleNamePlaceholder: 'Nom de la règle (ex. Blocage ASN Proxy)',
      asnInputPlaceholder: 'ASN séparés par virgule (ex. AS49505, AS131445)',
      saveRule: 'Activer la Règle',
      cancel: 'Annuler',
      autoBlockEngineTitle: 'Moteur de Blocage Automatisé Avancé (GEO-ASN-EE-SEA-AUTO-01)',
      runAutoBlockProbe: 'Tester le Blocage Automatique',
      exportBriefingPdf: 'Exporter PDF Vectoriel',
    },
    ebpfBsdHub: {
      tabLabel: 'eBPF · BSD · OpenBGPd',
      kicker: 'Architecture Pare-feu & Routeur Souverain Open-Source · Zéro Verrouillage',
      title: 'eBPF/XDP, Linux (Ubuntu & Debian), OpenBSD (PF & OpenBGPd) et FreeBSD — Remplacement Commercial',
      subtitle: 'Remplacez les pare-feu et routeurs commerciaux (Cisco, Juniper, Palo Alto, Fortinet, Check Point) par Linux eBPF/XDP à vitesse ligne, OpenBSD PF + OpenBGPd + rpki-client + CARP et FreeBSD netmap + IPFW/BIRD2.',
      subTabEbpf: 'Défense eBPF / XDP',
      subTabOsMatrix: 'Matrice OS (Linux/BSD)',
      subTabReplacement: 'Remplacement & TCO',
      subTabConfigLab: 'Labo Configurations',
      kpiEbpfDrop: 'Débit Rejet eBPF/XDP / Cœur',
      kpiOpenBgpd: 'OpenBGPd RPKI ROV Natif',
      kpiHaFailover: 'Bascule HA avec État',
      kpiTcoSavings: 'Réduction TCO sur 5 Ans',
      pipelineTitle: 'Pipeline Défense 4 Couches Linux eBPF / XDP & DDoS',
      pipelineSubtitle: 'Exécute du bytecode vérifié directement dans le pilote NIC avant l’allocation sk_buff.',
      stage1Name: 'Rejet Ligne Pilote NIC (XDP Natif / Offload)',
      stage1Desc: 'Élimine les floods SYN/UDP, bogons usurpés et préfixes ASN à haut risque via cartes BPF LPM Trie O(1) directement dans la file RX avant toute allocation noyau.',
      stage2Name: 'Inspection avec État & NAT (eBPF TC + nftables)',
      stage2Desc: 'Le trafic légitime passe dans des ensembles atomiques nftables et hooks eBPF TC pour le suivi d’état TCP/UDP, CGNAT et limitation de débit dynamique.',
      stage3Name: 'Zero-Trust Conteneurs & LSM Noyau (Cilium + Tetragon)',
      stage3Desc: 'Remplace kube-proxy et iptables par une microsegmentation L3–L7 par identité et un blocage d’appels système directement dans le noyau Linux.',
      stage4Name: 'IDS/IPS Zéro-Copie & FlowSpec (AF_XDP + Suricata)',
      stage4Desc: 'Transfère les flux suspects sans copie via AF_XDP vers Suricata tout en court-circuitant les flux légitimes validés et en signalant BGP FlowSpec/RTBH.',
      benchmarkTitle: 'Benchmarks de Survie DDoS & Paquets/Seconde',
      benchmarkSubtitle: 'Débit utile conservé sous attaque entre eBPF/XDP natif, nftables et iptables.',
      benchSynFlood: 'Flood TCP SYN',
      benchSynSummary: 'Sous flood SYN intense, nftables perd ~33 % de débit utile à cause de sk_buff et conntrack, tandis qu’eBPF/XDP natif conserve ~95 % du débit.',
      benchUdpAmp: 'Amplification UDP',
      benchUdpSummary: 'XDP_DROP dans le pilote NIC rejette 26 à 40 Mpps par cœur avant SoftIRQ, évitant toute saturation CPU sur Ubuntu et Debian.',
      benchMalformed: 'Flood Géo-ASN / Bogon',
      benchMalformedSummary: 'BPF_MAP_TYPE_LPM_TRIE effectue des recherches CIDR O(1) pour bloquer les ASN à haut risque d’Europe de l’Est et d’Asie du Sud-Est avec < 5 % de CPU.',
      benchL7Syscall: 'Conteneur L7 / Syscall',
      benchL7Summary: 'Les pare-feu L3/L4 ignorent les appels execve ; Cilium + Tetragon eBPF LSM bloquent l’exploitation directement dans le noyau.',
      osUbuntuRole: 'Bordure Cloud-Native, Zero-Trust Kubernetes & Scrubbing DDoS 100GbE eBPF/XDP',
      osUbuntuS1: 'Noyaux HWE Linux 6.8+ offrant un support XDP natif et déchargé SmartNIC (Intel ice/ixgbe, Mellanox mlx5).',
      osUbuntuS2: 'Intégration native Cilium, Tetragon, FRRouting, BIRD 2 et Suricata AF_XDP avec correctifs ESM 10 ans.',
      osUbuntuS3: 'Remplace Palo Alto PAN-OS, Cisco Firepower et les boîtiers anti-DDoS propriétaires sur serveurs standards.',
      osDebianRole: 'Routeur WAN Opérateur Durci, Appliance Souveraine & Socle VyOS',
      osDebianS1: 'Compilations reproductibles, surface d’attaque minimale, stabilité ABI exemplaire et zéro télémétrie.',
      osDebianS2: 'Socle de VyOS et routeurs FRRouting/BIRD2 avec ensembles nftables atomiques, xdp-tools et bascule BFD < 50 ms.',
      osDebianS3: 'Remplace les routeurs Cisco ASR/IOS-XE et boîtiers SD-WAN propriétaires en bordure opérateur.',
      osOpenBsdRole: 'Routeur de Bordure BGP Souverain Ultra-Durci, Pare-feu HA & Serveur de Routes IXP',
      osOpenBsdS1: 'PF, OpenBGPd, rpki-client, OpenOSPFD, CARP, pfsync, relayd et iked intégrés et audités dans le système de base.',
      osOpenBsdS2: 'Séparation de privilèges stricte avec pledge(2) et unveil(2) réduisant drastiquement l’impact d’une faille.',
      osOpenBsdS3: 'Fichiers texte /etc/pf.conf et /etc/bgpd.conf versionnés sous Git remplaçant Cisco, Fortinet et Check Point.',
      osFreeBsdRole: 'Routeur Opérateur 100GbE Multi-Cœurs, CGNAT Haute Performance & Pare-feu VNET',
      osFreeBsdS1: 'PF SMP, IPFW/dummynet et netmap zéro-copie (14,88+ Mpps) offrent un routage multi-cœurs très haut débit.',
      osFreeBsdS2: 'Jails VNET pour l’isolation multi-locataires et environnements ZFS avec retour arrière atomique instantané.',
      osFreeBsdS3: 'Socle de BSDRP et OPNsense ; remplace les routeurs Juniper MX/SRX et pare-feu UTM 40–100GbE sous licence.',
      replacesLabel: 'Remplace',
      fieldDataplane: 'Plan de Données Noyau & Pare-feu',
      fieldRouting: 'Routage & Validation RPKI',
      fieldHa: 'Haute Disponibilité & Bascule',
      fieldSecurity: 'Durcissement & Isolation',
      keyStrengthsTitle: 'Atouts Clés en Production',
      replacementMatrixTitle: 'Plans de Remplacement de Pare-feu & Routeurs Commerciaux',
      colCommercial: 'Équipement Commercial',
      colCategory: 'Rôle',
      colReplacement: 'Pile Open-Source de Remplacement',
      colAdvantages: 'Avantage Architectural & Sécurité',
      colSavings: 'Économie 5 Ans',
      catEdgeRouter: 'Routeur Bordure BGP',
      catCarrierFw: 'Bordure Opérateur / CGNAT',
      catNgfw: 'NGFW / IPS Entreprise',
      catPerimeterHa: 'Périmètre HA avec État',
      catDdosScrubber: 'Boîtier Anti-DDoS',
      catIxpRs: 'Serveur de Routes IXP',
      repCiscoWhy: 'Supprime les licences de débit ; rpki-client natif + OpenBGPd isolé ou FRR ECMP/IS-IS.',
      repJuniperWhy: 'FreeBSD netmap + PF/IPFW SMP + BIRD2 atteint 40–100GbE sur matériel standard avec snapshots ZFS.',
      repPaloAltoWhy: 'eBPF/XDP + nftables + Suricata AF_XDP + Cilium Tetragon assure la défense L3–L7 et noyau sans abonnement captif.',
      repFortinetWhy: 'OpenBSD PF + CARP/pfsync élimine les CVE VPN SSL propriétaires avec bascule d’état sous 15 ms.',
      repDdosWhy: 'XDP_DROP sur NIC Intel E810 / ConnectX-6 rejette 26–40 Mpps/cœur avec BGP FlowSpec (RFC 8955).',
      repIxpWhy: 'OpenBGPd + rpki-client + bgplgd (ou BIRD 2) opère les grands IXP européens avec filtrage RPKI instantané.',
      tcoCalculatorTitle: 'Calculateur TCO 5 Ans : Commercial vs Open-Source',
      tcoCommercialTotal: 'Total Commercial 5 Ans (Matériel + Licences)',
      tcoOssTotal: 'Total Open-Source 5 Ans (Serveurs + Ops)',
      tcoNetSavings: 'Économie Nette sur 5 Ans',
      configLabTitle: 'Laboratoire de Configurations de Production',
      referencesTitle: 'Normes RFC, DOI Académiques & Ouvrages',
    },
    threatCard: {
      expandForensics: 'Notes Forensiques',
      collapseForensics: 'Masquer Notes',
      forensicNotesTitle: 'Notes de Télémétrie Forensique IOC',
      firstSeenLabel: 'Première Détection (UTC)',
      lastUpdatedLabel: 'Dernière Mise à Jour',
      coordinatesLabel: 'Géo / Théâtre',
      targetSectorLabel: 'Secteur Ciblé',
      attributionLabel: 'Base d’Attribution',
      allCvesLabel: 'CVE Associées',
      containmentHintLabel: 'Triage Périmètre & SIEM',
      shareJson: 'Partager JSON',
      sharedJson: 'JSON Exporté',
      blockIoc: 'Bloquer IOC',
      blocked: 'Bloqué',
      updatedTag: 'MIS À JOUR',
      confidenceSuffix: '% conf.',
      asNumberLabel: 'Numéro AS',
      originCountryLabel: 'Pays d’Origine',
      inspectBtn: 'Inspecter',
      shareJsonTooltip: 'Exporter cette carte menace en résumé JSON formaté',
      filterByPrefix: 'Filtrer le flux par',
      unattributedAsn: 'ASN non attribué',
      quickSearchPlaceholder: 'Filtrage rapide par Numéro AS (ex. AS49505) ou Pays (ex. Russie, VN, CN)...',
      severityAll: 'Gravité : Toutes',
      severityCritHigh: 'Risque Critique + Élevé',
      severityCritical: 'Critique Uniquement',
      severityHigh: 'Élevé Uniquement',
      severityMedium: 'Moyen Uniquement',
      asnAll: 'Géofiltrage ASN : Tous',
      asnHighRiskOnly: 'ASN à Haut Risque EE / SEA',
      countrySortLabel: 'Pays',
      severitySortLabel: 'Gravité',
      telemetryFingerprintLabel: 'Empreinte Forensique',
      triTeamAlignmentTitle: 'Alignement Temps Réel Red · Blue · Purple Team',
      redTeamActionLabel: 'Émulation Red Team',
      blueTeamActionLabel: 'Détection & Blocage Blue Team',
      purpleTeamActionLabel: 'Validation d’Écart Purple Team',
      syncTeamsBtn: 'Synchroniser Red / Blue / Purple',
      teamsSyncedBtn: 'Synchronisé (3 Équipes)',
      broadcastTeamsBtn: 'Diffuser vers Équipes R/B/P',
      autoSyncTeamsLabel: 'Synchro Auto Critique → R/B/P',
      triTeamStatusPending: 'EN FILE',
      triTeamStatusEmulated: 'ÉMULÉ',
      triTeamStatusContained: 'CONFINÉ',
      triTeamStatusVerified: 'ÉCART CLOS',
      triTeamLiveCountLabel: 'briefs actifs sur Red · Blue · Purple',
      frameworkCrosswalkTitle: 'MITRE ATT&CK × NIST CSF 2.0 × SP 800-53 × EBIOS-RM',
      mitreMatrixLabel: 'Matrice MITRE',
      nistCsfLabel: 'NIST CSF 2.0',
      nist80053Label: 'NIST SP 800-53',
      ebiosRmLabel: 'ANSSI EBIOS-RM',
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
        full_circle_epc: 'Full-Circle EPC (360°)',
        topology: 'Netzwerktopologie',
        routing_protocols: 'ECMP, IS-IS & Routing',
        ztna: 'Zero Trust (ZTNA)',
        zero_trust_agents: 'Zero-Trust-Agenten',
        pam_microseg_hub: 'PAM & Mikroseg-Hub',
        rbac_abac: 'RBAC & ABAC Steuerung',
        file_gateway: 'OT/IT-PQC-Gateway',
        pqc_readiness: 'PQC-Reifegrad (SP 800-227)',
        vpn_pqc: 'OSS VPN & PQC-Tunnel',
        pqc_tunnel_monitor: 'PQC-Tunnel-Monitor',
        firewalls: 'Multi-OS-Firewalls',
        multi_os_lab: 'Multi-OS-Kernel-Labor',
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
        grc_eu_nasscom: 'GRC · EU & NASSCOM Hub',
        banking_ops: 'Zentralbanken & Banken SOC',
        dora_compliance: 'DORA CISO-Dashboard',
        nis2_recyf: 'NIS2 & RéCyF SI-Hub',
        security_policy_ops: 'Richtlinie, Stufe-1 & Betrieb',
        cyber_insurance: 'Cyber-Versicherung & Assurance',
        anssi_backup: 'ANSSI Backup & Restore (Atempo)',
        siem_hub: 'SIEM-Hub (Splunk · QRadar · OSS)',
        telecom_carrier: 'Telekom Carrier-SOC (5G · LI)',
        legal_vault: 'Rechtsbeweis-Tresor',
        uspto_ip_office: 'USPTO Patentamt & IP',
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
      downloadPaper: 'Kurzbericht laden (.md)',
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
      syncFeed: 'Feed synchronisieren',
      syncing: 'Synchronisiert...',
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
    siemForwarding: {
      hubKicker: 'Vereinheitlichte SIEM-Konnektoren, TLS/mTLS-Syslog & n8n SOAR',
      hubTitle: 'Splunk HEC, IBM QRadar mTLS-Syslog, n8n & Open-Source-SIEM-Hub',
      hubSubtitle: 'Leiten Sie Multi-OS-Firewall-, EDR- und ASN-Geofencing-Telemetrie in Echtzeit über TLS 1.3 mit gegenseitiger Zertifikatsauthentifizierung (mTLS) an Splunk HEC, IBM QRadar und n8n-Workflows weiter.',
      tlsMtlsSectionTitle: 'TLS 1.3-Verschlüsselung & Gegenseitige Zertifikatsauthentifizierung (mTLS)',
      tlsVersionLabel: 'TLS-Protokoll',
      cipherSuiteLabel: 'Cipher Suite',
      clientCertCnLabel: 'Client-Zertifikat CN',
      caFingerprintLabel: 'Root-CA SHA-256-Pin',
      mtlsEnforcedLabel: 'Gegenseitiges TLS (mTLS-Client-Zertifikat)',
      ocspStaplingLabel: 'OCSP / CRL-Pinning',
      syslogMirrorLabel: 'RFC 5425 TLS 6514 Spiegelung',
      startRealTime: 'Echtzeit Starten',
      streamingActive: 'Stream Aktiv',
      forwardBatch: 'Batch Senden',
      forwarding: 'Wird gesendet...',
      testDestination: 'mTLS Prüfen & Senden',
      testing: 'Prüfung...',
      exportRsyslogMtls: 'rsyslog-mtls.conf',
      n8nKicker: 'n8n SOAR-Automatisierung · TLS 1.3 + mTLS + HMAC-SHA-256',
      n8nTitle: 'n8n Echtzeit-SIEM-Fan-Out & Firewall-Orchestrierung',
      n8nSubtitle: 'Leiten Sie kritische SIEM-Warnungen und ASN-Geofencing-Sperren über einen importierbaren n8n-Workflow weiter, um IOCs anzureichern und Splunk HEC, QRadar sowie Firewalls zu steuern.',
      n8nWebhookUrlLabel: 'n8n HTTPS-Webhook-URL',
      n8nTriggerModeLabel: 'Workflow-Auslösemodus',
      n8nHmacSigningLabel: 'HMAC-SHA-256-Signatur',
      n8nMtlsClientAuthLabel: 'mTLS-Client-Zertifikat',
      n8nDispatchNow: 'An n8n Senden',
      n8nDispatching: 'Wird ausgelöst...',
      n8nExportWorkflow: 'n8n-Workflow Exportieren (.json)',
      n8nAutoTrigger: 'Auto-Trigger',
      n8nAutoActive: 'Live-Trigger (15s)',
      n8nPipelineTitle: 'Live n8n-Ausführungsgraph',
      n8nFanoutTargets: 'Aktive Fan-Out-Knoten',
    },
    asnGeofencing: {
      tabLabel: 'ASN-Geofencing',
      kicker: 'Autonome-Systeme-Perimeterabwehr · BGP RTBH & Multi-OS',
      title: 'Regionales ASN-Geofencing & Sperrung Hochriskanter Autonomer Systeme',
      subtitle: 'Setzen Sie deterministische Ein- und Ausgangssperren gegen hochriskante autonome Systeme aus Osteuropa und Südostasien auf OpenBSD PF, Linux nftables/eBPF, BGP-Route-Maps und n8n/SIEM durch.',
      pushToFleet: 'Auf Firewall-Flotte Ausrollen',
      pushing: 'Synchronisiere...',
      triggerN8nAlert: 'n8n + SIEM-Alarm Auslösen',
      addRuleButton: 'ASN-Geofence-Regel Hinzufügen',
      regionEasternEurope: 'Osteuropa',
      regionSoutheastAsia: 'Südostasien',
      regionAllBlocked: 'Alle Regionen',
      statusEnforcing: 'Aktiv',
      statusPaused: 'Pausiert',
      activeRulesMetric: 'Aktive Geofence-Regeln',
      blockedAsnsMetric: 'Gesperrte Risiko-ASNs',
      coveredPrefixesMetric: 'Durchgesetzte CIDR-Präfixe',
      enforcementTargetMetric: 'Multi-OS-Firewall-Ziele',
      multiOsSynthesisTitle: 'Synthetisierte Multi-OS- & BGP-Richtlinie',
      ruleNamePlaceholder: 'Regelname (z. B. Offshore-Proxy-ASNs sperren)',
      asnInputPlaceholder: 'ASNs kommagetrennt (z. B. AS49505, AS131445)',
      saveRule: 'Regel Aktivieren',
      cancel: 'Abbrechen',
      autoBlockEngineTitle: 'Automatisierte Sperr-Engine (GEO-ASN-EE-SEA-AUTO-01)',
      runAutoBlockProbe: 'Auto-Block-Traffic-Test Starten',
      exportBriefingPdf: 'Vektor-PDF Exportieren',
    },
    ebpfBsdHub: {
      tabLabel: 'eBPF · BSD · OpenBGPd',
      kicker: 'Souveräne Open-Source-Firewall- & Router-Architektur · Kein Vendor-Lock-In',
      title: 'eBPF/XDP, Linux (Ubuntu & Debian), OpenBSD (PF & OpenBGPd) & FreeBSD — Ersatz-Hub',
      subtitle: 'Ersetzen Sie proprietäre Firewalls und Carrier-Router (Cisco, Juniper, Palo Alto, Fortinet, Check Point) durch Line-Rate Linux eBPF/XDP, OpenBSD PF + OpenBGPd + rpki-client + CARP sowie FreeBSD netmap + IPFW/BIRD2.',
      subTabEbpf: 'eBPF / XDP Abwehr',
      subTabOsMatrix: 'OS-Architekturmatrix',
      subTabReplacement: 'Hersteller-Ersatz & TCO',
      subTabConfigLab: 'Konfigurations-Labor',
      kpiEbpfDrop: 'eBPF/XDP Drop-Rate / Kern',
      kpiOpenBgpd: 'OpenBGPd Natives RPKI ROV',
      kpiHaFailover: 'Stateful HA-Failover',
      kpiTcoSavings: '5-Jahres-TCO-Ersparnis',
      pipelineTitle: '4-Stufen Linux eBPF / XDP Sicherheits- & DDoS-Pipeline',
      pipelineSubtitle: 'Führt verifizierten Bytecode direkt im NIC-Treiber vor der sk_buff-Allokation aus.',
      stage1Name: 'Line-Rate NIC-Drop (Native / Offloaded XDP)',
      stage1Desc: 'Verwirft SYN/UDP-Floods, Bogons und Risiko-ASN-Präfixe per O(1) BPF-LPM-Trie direkt im RX-Ring ohne Kernel-Speicherbelegung.',
      stage2Name: 'Stateful Inspection & NAT (eBPF TC + nftables)',
      stage2Desc: 'Bereinigter Verkehr durchläuft atomare nftables-Sets und eBPF-TC-Hooks für Zustandsprüfung, CGNAT und Ratenbegrenzung.',
      stage3Name: 'Workload Zero-Trust & Kernel-LSM (Cilium + Tetragon)',
      stage3Desc: 'Ersetzt kube-proxy und iptables durch identitätsbasierte L3–L7-Mikrosegmentierung und Syscall-Durchsetzung im Kernel.',
      stage4Name: 'Zero-Copy IDS/IPS & FlowSpec (AF_XDP + Suricata)',
      stage4Desc: 'Leitet verdächtige Ströme per AF_XDP kopierfrei an Suricata, während geprüfte Flows via eBPF umgangen und BGP FlowSpec ausgelöst werden.',
      benchmarkTitle: 'DDoS- & Paketraten-Benchmarks',
      benchmarkSubtitle: 'Erhaltener Nutzdurchsatz unter Last: Native eBPF/XDP vs. nftables vs. iptables.',
      benchSynFlood: 'TCP SYN-Flood',
      benchSynSummary: 'Unter starkem SYN-Flood verliert nftables ca. 33 % Durchsatz durch sk_buff/Conntrack; natives eBPF/XDP hält ca. 95 % aufrecht.',
      benchUdpAmp: 'UDP-Amplifikation',
      benchUdpSummary: 'XDP_DROP im NIC-Treiber verwirft 26–40 Mpps pro Kern vor SoftIRQ und verhindert CPU-Überlastung auf Ubuntu/Debian.',
      benchMalformed: 'Geo-ASN / Bogon-Flood',
      benchMalformedSummary: 'BPF_MAP_TYPE_LPM_TRIE prüft gesperrte Osteuropa- und Südostasien-ASNs in O(1) bei unter 5 % CPU-Last.',
      benchL7Syscall: 'L7 Container / Syscall',
      benchL7Summary: 'Klassische L3/L4-Firewalls sehen keine Syscalls; Cilium + Tetragon eBPF-LSM blockieren Exploits direkt im Kernel.',
      osUbuntuRole: 'Cloud-Native Edge, Kubernetes Zero-Trust & 100GbE eBPF/XDP DDoS-Scrubbing',
      osUbuntuS1: 'Aktuelle HWE Linux-6.8+-Kernel mit ausgereiftem Native/Offloaded-XDP-Treibersupport (Intel ice/ixgbe, Mellanox mlx5).',
      osUbuntuS2: 'Erstklassige Pakete für Cilium, Tetragon, FRRouting, BIRD 2 und Suricata AF_XDP inkl. 10 Jahre ESM-Sicherheit.',
      osUbuntuS3: 'Ersetzt Palo Alto PAN-OS, Cisco Firepower und Hardware-DDoS-Scrubber auf Standard-x86_64/ARM64-Servern.',
      osDebianRole: 'Minimal gehärteter Carrier-WAN-Router, souveräne Appliance & VyOS-Basis',
      osDebianS1: 'Reproduzierbare Builds, minimale Angriffsfläche, hohe ABI-Stabilität und null proprietäre Telemetrie.',
      osDebianS2: 'Basis für VyOS und Carrier-FRR/BIRD2-Router mit atomaren nftables-Sets, xdp-tools und BFD-Failover unter 50 ms.',
      osDebianS3: 'Ersetzt Cisco ASR/IOS-XE WAN-Router und proprietäre SD-WAN-Appliances.',
      osOpenBsdRole: 'Hochgehärteter BGP-Edge-Router, Stateful-HA-Firewall & IXP-Route-Server',
      osOpenBsdS1: 'PF, OpenBGPd, rpki-client, OpenOSPFD, CARP, pfsync, relayd und iked als auditiertes Gesamtsystem im Basissystem.',
      osOpenBsdS2: 'Privilegientrennung mit pledge(2) und unveil(2) minimiert die Auswirkungen potenzieller Schwachstellen.',
      osOpenBsdS3: 'Klartext-Dateien /etc/pf.conf & /etc/bgpd.conf ermöglichen GitOps-Audit statt Cisco/Fortinet/Check-Point-Lock-in.',
      osFreeBsdRole: '100GbE Multi-Core Carrier-Router, Hochleistungs-CGNAT & VNET-Firewall',
      osFreeBsdS1: 'SMP-skaliertes PF, IPFW/dummynet und netmap Zero-Copy-I/O (14,88+ Mpps) für extremen Multi-Core-Durchsatz.',
      osFreeBsdS2: 'VNET-Jails trennen Mandanten-Routingtabellen sauber; ZFS Boot Environments erlauben sofortiges Rollback.',
      osFreeBsdS3: 'Basis von BSDRP und OPNsense; ersetzt Juniper MX/SRX Carrier-Router und lizenzierte 40–100GbE-UTMs.',
      replacesLabel: 'Ersetzt',
      fieldDataplane: 'Kernel-Dataplane & Firewall',
      fieldRouting: 'Routing & RPKI-Stack',
      fieldHa: 'Hochverfügbarkeit & Failover',
      fieldSecurity: 'Härtung & Isolation',
      keyStrengthsTitle: 'Kernstärken im Produktivbetrieb',
      replacementMatrixTitle: 'Blaupausen für den Ersatz Kommerzieller Firewalls & Router',
      colCommercial: 'Kommerzielle Appliance',
      colCategory: 'Rolle',
      colReplacement: 'Open-Source-Ersatz-Stack',
      colAdvantages: 'Architektur- & Sicherheitsvorteil',
      colSavings: '5-J.-Ersparnis',
      catEdgeRouter: 'BGP-Edge-Router',
      catCarrierFw: 'Carrier-Border / CGNAT',
      catNgfw: 'Enterprise NGFW / IPS',
      catPerimeterHa: 'Stateful Perimeter-HA',
      catDdosScrubber: 'DDoS-Scrubber',
      catIxpRs: 'IXP-Route-Server',
      repCiscoWhy: 'Keine Durchsatzlizenzen; natives rpki-client ROV + isoliertes OpenBGPd oder FRR ECMP/IS-IS.',
      repJuniperWhy: 'FreeBSD netmap + SMP PF/IPFW + BIRD2 liefert 40–100GbE auf Standard-Servern inkl. ZFS-Rollback.',
      repPaloAltoWhy: 'eBPF/XDP + nftables + Suricata AF_XDP + Cilium Tetragon bietet L3–L7- und Syscall-Schutz ohne Abo-Zwang.',
      repFortinetWhy: 'Auditiertes OpenBSD PF + CARP/pfsync vermeidet proprietäre SSL-VPN-CVEs mit <15 ms Failover.',
      repDdosWhy: 'XDP_DROP in Intel-E810-/ConnectX-6-Ringen verwirft 26–40 Mpps/Kern inkl. BGP FlowSpec (RFC 8955).',
      repIxpWhy: 'OpenBGPd + rpki-client + bgplgd (oder BIRD 2) betreibt große europäische IXPs mit sofortiger RPKI-Prüfung.',
      tcoCalculatorTitle: '5-Jahres-TCO-Rechner: Kommerziell vs. Open-Source',
      tcoCommercialTotal: 'Kommerziell 5 Jahre (Hardware + Lizenzen)',
      tcoOssTotal: 'Open-Source 5 Jahre (White-Box + Betrieb)',
      tcoNetSavings: 'Netto-Ersparnis über 5 Jahre',
      configLabTitle: 'Produktionsfertiges Konfigurations-Labor',
      referencesTitle: 'RFC-Standards, Akademische DOIs & Fachbücher',
    },
    threatCard: {
      expandForensics: 'Forensik-Notizen',
      collapseForensics: 'Forensik ausblenden',
      forensicNotesTitle: 'Forensische IOC-Telemetrie-Notizen',
      firstSeenLabel: 'Erstmalig erfasst (UTC)',
      lastUpdatedLabel: 'Zuletzt aktualisiert',
      coordinatesLabel: 'Geo / Sektor',
      targetSectorLabel: 'Zielbranche',
      attributionLabel: 'Zuordnungsbasis',
      allCvesLabel: 'Verknüpfte CVEs',
      containmentHintLabel: 'Perimeter- & SIEM-Triage',
      shareJson: 'JSON teilen',
      sharedJson: 'JSON exportiert',
      blockIoc: 'IOC sperren',
      blocked: 'Gesperrt',
      updatedTag: 'AKTUALISIERT',
      confidenceSuffix: '% Konf.',
      asNumberLabel: 'AS-Nummer',
      originCountryLabel: 'Herkunftsland',
      inspectBtn: 'Prüfen',
      shareJsonTooltip: 'Diese Bedrohungskarte als formatierte JSON-Zusammenfassung exportieren',
      filterByPrefix: 'Feed filtern nach',
      unattributedAsn: 'Nicht zugeordnete ASN',
      quickSearchPlaceholder: 'Schnellfilter nach AS-Nummer (z. B. AS49505) oder Land (z. B. Russland, VN, CN)...',
      severityAll: 'Schweregrad: Alle',
      severityCritHigh: 'Kritisch + Hohes Risiko',
      severityCritical: 'Nur Kritisch',
      severityHigh: 'Nur Hoch',
      severityMedium: 'Nur Mittel',
      asnAll: 'ASN-Geofencing: Alle ASNs',
      asnHighRiskOnly: 'Nur Hochrisiko-ASNs (EE / SEA)',
      countrySortLabel: 'Land',
      severitySortLabel: 'Schweregrad',
      telemetryFingerprintLabel: 'Forensik-Fingerabdruck',
      triTeamAlignmentTitle: 'Echtzeit-Abgleich Red · Blue · Purple Team',
      redTeamActionLabel: 'Red-Team-Emulation',
      blueTeamActionLabel: 'Blue-Team-Erkennung & Sperre',
      purpleTeamActionLabel: 'Purple-Team-Lückenprüfung',
      syncTeamsBtn: 'An Red / Blue / Purple senden',
      teamsSyncedBtn: 'Alle 3 Teams aktuell',
      broadcastTeamsBtn: 'Gefilterte IOCs an R/B/P senden',
      autoSyncTeamsLabel: 'Auto-Sync Hochrisiko → R/B/P',
      triTeamStatusPending: 'BEREIT',
      triTeamStatusEmulated: 'EMULIERT',
      triTeamStatusContained: 'EINGEDÄMMT',
      triTeamStatusVerified: 'LÜCKE GESCHLOSSEN',
      triTeamLiveCountLabel: 'Briefings aktiv bei Red · Blue · Purple',
      frameworkCrosswalkTitle: 'MITRE ATT&CK × NIST CSF 2.0 × SP 800-53 × EBIOS-RM',
      mitreMatrixLabel: 'MITRE-Matrix',
      nistCsfLabel: 'NIST CSF 2.0',
      nist80053Label: 'NIST SP 800-53',
      ebiosRmLabel: 'ANSSI EBIOS-RM',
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
        full_circle_epc: 'EPC Ciclo Completo (360°)',
        topology: 'Topología de Red',
        routing_protocols: 'ECMP, IS-IS y Enrutamiento',
        ztna: 'Zero Trust (ZTNA)',
        zero_trust_agents: 'Agentes Zero Trust',
        pam_microseg_hub: 'Hub PAM y Microseg',
        rbac_abac: 'Política RBAC y ABAC',
        file_gateway: 'Pasarela PQC OT/IT',
        pqc_readiness: 'Preparación PQC (SP 800-227)',
        vpn_pqc: 'VPN Open-Source y PQC',
        pqc_tunnel_monitor: 'Monitor Túneles PQC',
        firewalls: 'Firewalls Multi-OS',
        multi_os_lab: 'Lab Kernel Multi-OS',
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
        grc_eu_nasscom: 'GRC · Gobernanza UE y NASSCOM',
        banking_ops: 'SOC Bancos Centrales y Banca',
        dora_compliance: 'Panel CISO DORA',
        nis2_recyf: 'Gobernanza NIS2 y RéCyF',
        security_policy_ops: 'Política, Controles N1 y MCO',
        cyber_insurance: 'Ciberseguro y Aseguramiento',
        anssi_backup: 'Respaldo ANSSI y Atempo',
        siem_hub: 'Hub SIEM (Splunk · QRadar · OSS)',
        telecom_carrier: 'SOC Operador Telecom (5G · LI)',
        legal_vault: 'Bóveda de Pruebas Legales',
        uspto_ip_office: 'Oficina de Patentes USPTO',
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
      edrTitle: 'Análisis forense de memoria en menos de 2 ms integrado con contención perimetral y pruebas DORA.',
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
    siemForwarding: {
      hubKicker: 'Conectores SIEM Unificados, Syslog TLS/mTLS y SOAR n8n',
      hubTitle: 'Centro SIEM Splunk HEC, IBM QRadar Syslog mTLS, n8n y Código Abierto',
      hubSubtitle: 'Reenvíe en tiempo real telemetría de firewalls multi-SO, EDR y geocercado ASN sobre TLS 1.3 con autenticación mutua por certificado (mTLS) hacia Splunk HEC, IBM QRadar y flujos de trabajo n8n.',
      tlsMtlsSectionTitle: 'Cifrado TLS 1.3 y Autenticación Mutua por Certificado (mTLS)',
      tlsVersionLabel: 'Protocolo TLS',
      cipherSuiteLabel: 'Conjunto de Cifrado',
      clientCertCnLabel: 'CN Certificado Cliente',
      caFingerprintLabel: 'Huella CA SHA-256',
      mtlsEnforcedLabel: 'TLS Mutuo (Certificado Cliente mTLS)',
      ocspStaplingLabel: 'Anclaje OCSP / CRL',
      syslogMirrorLabel: 'Espejo Syslog RFC 5425 TLS 6514',
      startRealTime: 'Iniciar Tiempo Real',
      streamingActive: 'Transmitiendo',
      forwardBatch: 'Enviar Lote',
      forwarding: 'Enviando...',
      testDestination: 'Probar mTLS y Enviar',
      testing: 'Verificando...',
      exportRsyslogMtls: 'rsyslog-mtls.conf',
      n8nKicker: 'Automatización SOAR n8n · TLS 1.3 + mTLS + HMAC-SHA-256',
      n8nTitle: 'Orquestación en Tiempo Real n8n, Distribución SIEM y Firewalls',
      n8nSubtitle: 'Enrute alertas SIEM críticas y bloqueos ASN mediante un flujo n8n importable para enriquecer IOCs, distribuir a Splunk HEC y QRadar, y ejecutar contención inmediata.',
      n8nWebhookUrlLabel: 'URL Webhook HTTPS de n8n',
      n8nTriggerModeLabel: 'Modo de Disparo',
      n8nHmacSigningLabel: 'Firma HMAC-SHA-256',
      n8nMtlsClientAuthLabel: 'Certificado Cliente mTLS',
      n8nDispatchNow: 'Enviar a n8n',
      n8nDispatching: 'Enviando...',
      n8nExportWorkflow: 'Exportar Flujo n8n (.json)',
      n8nAutoTrigger: 'Auto-Disparo',
      n8nAutoActive: 'Disparo Activo (15s)',
      n8nPipelineTitle: 'Grafo de Ejecución n8n en Vivo',
      n8nFanoutTargets: 'Nodos de Salida Activos',
    },
    asnGeofencing: {
      tabLabel: 'Geocercado ASN',
      kicker: 'Defensa Perimetral por Sistema Autónomo · BGP RTBH y Multi-SO',
      title: 'Geocercado ASN Regional y Bloqueo de Sistemas Autónomos de Alto Riesgo',
      subtitle: 'Aplique bloqueos deterministas de entrada y salida contra sistemas autónomos de alto riesgo originados en Europa del Este y el Sudeste Asiático en OpenBSD PF, Linux nftables/eBPF, BGP y n8n/SIEM.',
      pushToFleet: 'Desplegar en Flota Firewall',
      pushing: 'Sincronizando...',
      triggerN8nAlert: 'Disparar Alerta n8n + SIEM',
      addRuleButton: 'Añadir Regla ASN',
      regionEasternEurope: 'Europa del Este',
      regionSoutheastAsia: 'Sudeste Asiático',
      regionAllBlocked: 'Todas las Regiones',
      statusEnforcing: 'Aplicando',
      statusPaused: 'Pausada',
      activeRulesMetric: 'Reglas de Geocercado Activas',
      blockedAsnsMetric: 'ASNs de Alto Riesgo Bloqueados',
      coveredPrefixesMetric: 'Prefijos CIDR Bloqueados',
      enforcementTargetMetric: 'Firewalls Multi-SO Destino',
      multiOsSynthesisTitle: 'Política Multi-SO y BGP Sintetizada',
      ruleNamePlaceholder: 'Nombre de regla (ej. Bloquear ASNs Proxy)',
      asnInputPlaceholder: 'ASNs separados por coma (ej. AS49505, AS131445)',
      saveRule: 'Activar Regla',
      cancel: 'Cancelar',
      autoBlockEngineTitle: 'Motor Avanzado de Bloqueo Automático (GEO-ASN-EE-SEA-AUTO-01)',
      runAutoBlockProbe: 'Probar Bloqueo Automático',
      exportBriefingPdf: 'Exportar PDF Vectorial',
    },
    ebpfBsdHub: {
      tabLabel: 'eBPF · BSD · OpenBGPd',
      kicker: 'Arquitectura Soberana Open-Source de Firewall y Router · Sin Dependencia',
      title: 'eBPF/XDP, Linux (Ubuntu y Debian), OpenBSD (PF y OpenBGPd) y FreeBSD — Centro de Reemplazo',
      subtitle: 'Reemplace firewalls y routers comerciales (Cisco, Juniper, Palo Alto, Fortinet, Check Point) con Linux eBPF/XDP a velocidad de línea, OpenBSD PF + OpenBGPd + rpki-client + CARP y FreeBSD netmap + IPFW/BIRD2.',
      subTabEbpf: 'Defensa eBPF / XDP',
      subTabOsMatrix: 'Matriz SO (Linux/BSD)',
      subTabReplacement: 'Reemplazos y TCO',
      subTabConfigLab: 'Lab de Configuración',
      kpiEbpfDrop: 'Tasa Descarte eBPF/XDP',
      kpiOpenBgpd: 'OpenBGPd RPKI ROV Nativo',
      kpiHaFailover: 'Conmutación HA con Estado',
      kpiTcoSavings: 'Ahorro TCO a 5 Años',
      pipelineTitle: 'Pipeline de Defensa en 4 Capas Linux eBPF / XDP y DDoS',
      pipelineSubtitle: 'Ejecuta bytecode verificado en el controlador NIC antes de asignar memoria sk_buff.',
      stage1Name: 'Descarte en Driver NIC (XDP Nativo / Offload)',
      stage1Desc: 'Descarta inundaciones SYN/UDP, bogons y prefijos ASN de alto riesgo mediante mapas BPF LPM Trie O(1) antes de cualquier asignación del kernel.',
      stage2Name: 'Inspección con Estado y NAT (eBPF TC + nftables)',
      stage2Desc: 'El tráfico limpio atraviesa conjuntos atómicos nftables y hooks eBPF TC para seguimiento TCP/UDP, CGNAT y limitación dinámica.',
      stage3Name: 'Zero-Trust Contenedores y LSM (Cilium + Tetragon)',
      stage3Desc: 'Sustituye kube-proxy e iptables por microsegmentación L3–L7 por identidad y control de syscalls directamente en el kernel.',
      stage4Name: 'IDS/IPS Zero-Copy y FlowSpec (AF_XDP + Suricata)',
      stage4Desc: 'Envía flujos sospechosos sin copia vía AF_XDP a Suricata mientras flujos legítimos evitan CPU y disparan BGP FlowSpec/RTBH.',
      benchmarkTitle: 'Benchmarks de Supervivencia DDoS y PPS',
      benchmarkSubtitle: 'Rendimiento útil retenido bajo ataque: eBPF/XDP nativo vs. nftables vs. iptables.',
      benchSynFlood: 'Inundación TCP SYN',
      benchSynSummary: 'Bajo SYN flood intenso, nftables pierde ~33 % de rendimiento por presión en sk_buff/conntrack, mientras eBPF/XDP nativo retiene ~95 %.',
      benchUdpAmp: 'Amplificación UDP',
      benchUdpSummary: 'XDP_DROP en el driver NIC descarta 26–40 Mpps por núcleo antes de SoftIRQ, evitando saturación de CPU en Ubuntu y Debian.',
      benchMalformed: 'Flood Geo-ASN / Bogon',
      benchMalformedSummary: 'BPF_MAP_TYPE_LPM_TRIE realiza búsquedas CIDR O(1) para bloquear ASNs de Europa del Este y Sudeste Asiático con < 5 % de CPU.',
      benchL7Syscall: 'Contenedor L7 / Syscall',
      benchL7Summary: 'Los firewalls L3/L4 no ven llamadas execve; Cilium + Tetragon eBPF LSM bloquean exploits dentro del kernel.',
      osUbuntuRole: 'Borde Cloud-Native, Zero-Trust Kubernetes y Mitigación DDoS 100GbE eBPF/XDP',
      osUbuntuS1: 'Kernels HWE Linux 6.8+ con soporte maduro XDP nativo/descargado (Intel ice/ixgbe, Mellanox mlx5).',
      osUbuntuS2: 'Paquetes de primer nivel para Cilium, Tetragon, FRRouting, BIRD 2 y Suricata AF_XDP con 10 años ESM.',
      osUbuntuS3: 'Reemplaza Palo Alto PAN-OS, Cisco Firepower y mitigadores DDoS propietarios en hardware estándar.',
      osDebianRole: 'Router WAN Operador Endurecido, Appliance Soberano y Base VyOS',
      osDebianS1: 'Compilaciones reproducibles, superficie mínima, estabilidad ABI y cero telemetría comercial.',
      osDebianS2: 'Impulsa VyOS y routers FRRouting/BIRD2 con conjuntos nftables atómicos, xdp-tools y BFD < 50 ms.',
      osDebianS3: 'Reemplaza routers Cisco ASR/IOS-XE de borde WAN y appliances SD-WAN propietarios.',
      osOpenBsdRole: 'Router BGP Soberano Ultra-Endurecido, Firewall HA y Route Server IXP',
      osOpenBsdS1: 'PF, OpenBGPd, rpki-client, OpenOSPFD, CARP, pfsync, relayd e iked auditados dentro del sistema base.',
      osOpenBsdS2: 'Separación estricta de privilegios con pledge(2) y unveil(2) que minimiza el impacto de vulnerabilidades.',
      osOpenBsdS3: 'Configuraciones planas /etc/pf.conf y /etc/bgpd.conf bajo GitOps sustituyen Cisco, Fortinet y Check Point.',
      osFreeBsdRole: 'Router Operador 100GbE Multi-Núcleo, CGNAT de Alto Rendimiento y Firewall VNET',
      osFreeBsdS1: 'PF SMP, IPFW/dummynet y netmap zero-copy (14,88+ Mpps) ofrecen reenvío multi-núcleo masivo.',
      osFreeBsdS2: 'Jails VNET aíslan tablas multi-inquilino y entornos ZFS permiten reversión atómica instantánea.',
      osFreeBsdS3: 'Base de BSDRP y OPNsense; reemplaza Juniper MX/SRX y appliances UTM 40–100GbE con licencia.',
      replacesLabel: 'Reemplaza',
      fieldDataplane: 'Plano de Datos Kernel y Firewall',
      fieldRouting: 'Enrutamiento y RPKI',
      fieldHa: 'Alta Disponibilidad y Conmutación',
      fieldSecurity: 'Endurecimiento y Aislamiento',
      keyStrengthsTitle: 'Ventajas Clave en Producción',
      replacementMatrixTitle: 'Planos de Reemplazo de Firewalls y Routers Comerciales',
      colCommercial: 'Appliance Comercial',
      colCategory: 'Rol',
      colReplacement: 'Stack Open-Source de Reemplazo',
      colAdvantages: 'Ventaja Arquitectónica y de Seguridad',
      colSavings: 'Ahorro 5 Años',
      catEdgeRouter: 'Router Borde BGP',
      catCarrierFw: 'Borde Operador / CGNAT',
      catNgfw: 'NGFW / IPS Empresarial',
      catPerimeterHa: 'Perímetro HA con Estado',
      catDdosScrubber: 'Mitigador DDoS',
      catIxpRs: 'Route Server IXP',
      repCiscoWhy: 'Elimina licencias por ancho de banda; rpki-client nativo + OpenBGPd aislado o FRR ECMP/IS-IS.',
      repJuniperWhy: 'FreeBSD netmap + PF/IPFW SMP + BIRD2 logra 40–100GbE en servidores estándar con rollback ZFS.',
      repPaloAltoWhy: 'eBPF/XDP + nftables + Suricata AF_XDP + Cilium Tetragon brinda defensa L3–L7 y kernel sin suscripción cautiva.',
      repFortinetWhy: 'OpenBSD PF + CARP/pfsync auditado elimina CVEs de VPN SSL propietario con failover < 15 ms.',
      repDdosWhy: 'XDP_DROP en Intel E810 / ConnectX-6 descarta 26–40 Mpps/núcleo con BGP FlowSpec (RFC 8955).',
      repIxpWhy: 'OpenBGPd + rpki-client + bgplgd (o BIRD 2) opera grandes IXPs europeos con filtrado RPKI inmediato.',
      tcoCalculatorTitle: 'Calculadora TCO a 5 Años: Comercial vs. Open-Source',
      tcoCommercialTotal: 'Total Comercial 5 Años (CapEx + Licencias)',
      tcoOssTotal: 'Total Open-Source 5 Años (Hardware + Ops)',
      tcoNetSavings: 'Ahorro Neto en 5 Años',
      configLabTitle: 'Laboratorio de Configuraciones Listas para Producción',
      referencesTitle: 'Estándares RFC, DOIs Académicos y Libros',
    },
    threatCard: {
      expandForensics: 'Notas Forenses',
      collapseForensics: 'Ocultar Forenses',
      forensicNotesTitle: 'Notas de Telemetría Forense IOC',
      firstSeenLabel: 'Primera Detección (UTC)',
      lastUpdatedLabel: 'Última Actualización',
      coordinatesLabel: 'Geo / Región',
      targetSectorLabel: 'Sector Objetivo',
      attributionLabel: 'Base de Atribución',
      allCvesLabel: 'CVEs Vinculados',
      containmentHintLabel: 'Triaje Perimetral y SIEM',
      shareJson: 'Compartir JSON',
      sharedJson: 'JSON Exportado',
      blockIoc: 'Bloquear IOC',
      blocked: 'Bloqueado',
      updatedTag: 'ACTUALIZADO',
      confidenceSuffix: '% conf.',
      asNumberLabel: 'Número AS',
      originCountryLabel: 'País de Origen',
      inspectBtn: 'Inspeccionar',
      shareJsonTooltip: 'Exportar esta tarjeta de amenaza como resumen JSON formateado',
      filterByPrefix: 'Filtrar feed por',
      unattributedAsn: 'ASN sin atribuir',
      quickSearchPlaceholder: 'Filtro rápido por Número AS (ej. AS49505) o País (ej. Rusia, VN, CN)...',
      severityAll: 'Severidad: Todas',
      severityCritHigh: 'Riesgo Crítico + Alto',
      severityCritical: 'Solo Crítico',
      severityHigh: 'Solo Alto',
      severityMedium: 'Solo Medio',
      asnAll: 'Geocerca ASN: Todos',
      asnHighRiskOnly: 'Solo ASN de Alto Riesgo EE / SEA',
      countrySortLabel: 'País',
      severitySortLabel: 'Severidad',
      telemetryFingerprintLabel: 'Huella Forense',
      triTeamAlignmentTitle: 'Alineación en Vivo Red · Blue · Purple Team',
      redTeamActionLabel: 'Emulación Red Team',
      blueTeamActionLabel: 'Detección y Bloqueo Blue Team',
      purpleTeamActionLabel: 'Validación de Brecha Purple Team',
      syncTeamsBtn: 'Sincronizar Red / Blue / Purple',
      teamsSyncedBtn: 'Sincronizado (3 Equipos)',
      broadcastTeamsBtn: 'Difundir Filtrados a R/B/P',
      autoSyncTeamsLabel: 'Auto-Sync Alta Sev. → R/B/P',
      triTeamStatusPending: 'EN COLA',
      triTeamStatusEmulated: 'EMULADO',
      triTeamStatusContained: 'CONTENIDO',
      triTeamStatusVerified: 'BRECHA CERRADA',
      triTeamLiveCountLabel: 'informes activos en Red · Blue · Purple',
      frameworkCrosswalkTitle: 'MITRE ATT&CK × NIST CSF 2.0 × SP 800-53 × EBIOS-RM',
      mitreMatrixLabel: 'Matriz MITRE',
      nistCsfLabel: 'NIST CSF 2.0',
      nist80053Label: 'NIST SP 800-53',
      ebiosRmLabel: 'ANSSI EBIOS-RM',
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
        full_circle_epc: 'フルサークルEPC (360°)',
        topology: 'トポロジー',
        routing_protocols: 'ECMP・IS-IS・ルーティング',
        ztna: 'ゼロトラスト (ZTNA)',
        zero_trust_agents: 'ゼロトラストエージェント',
        pam_microseg_hub: 'PAM・マイクロセグメント',
        rbac_abac: 'RBAC・ABAC アクセス制御',
        file_gateway: 'OT/IT PQCゲートウェイ',
        pqc_readiness: 'PQC対応度 (SP 800-227)',
        vpn_pqc: 'OSS VPN & PQCトンネル',
        pqc_tunnel_monitor: 'PQCトンネル監視',
        firewalls: 'マルチOSファイアウォール',
        multi_os_lab: 'マルチOSカーネルラボ',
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
        grc_eu_nasscom: 'GRC・EU・NASSCOMガバナンス',
        banking_ops: '中央銀行・銀行SOC司令部',
        dora_compliance: 'DORA CISOダッシュボード',
        nis2_recyf: 'NIS2・RéCyFガバナンス',
        security_policy_ops: 'ポリシー・L1点検・保守運用',
        cyber_insurance: 'サイバー保険・アシュアランス',
        anssi_backup: 'ANSSI認証バックアップ (Atempo)',
        siem_hub: 'SIEM連携ハブ (Splunk・QRadar・OSS)',
        telecom_carrier: '通信キャリアSOC (5G・LI)',
        legal_vault: '法的証拠保管庫',
        uspto_ip_office: '米国特許商標庁 (USPTO IP)',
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
    siemForwarding: {
      hubKicker: '統合SIEMコネクタ・TLS/mTLS Syslog・n8n SOAR',
      hubTitle: 'Splunk HEC・IBM QRadar mTLS Syslog・n8n & OSS SIEMハブ',
      hubSubtitle: 'マルチOSファイアウォール、EDR、ASNジオフェンシングのテレメトリをTLS 1.3および相互証明書認証（mTLS）でSplunk HEC、IBM QRadar、n8nワークフローへリアルタイム転送します。',
      tlsMtlsSectionTitle: 'TLS 1.3暗号化および相互証明書認証（mTLS）',
      tlsVersionLabel: 'TLSプロトコル',
      cipherSuiteLabel: '暗号スイート',
      clientCertCnLabel: 'クライアント証明書CN',
      caFingerprintLabel: 'ルートCA SHA-256ピン',
      mtlsEnforcedLabel: '相互TLS（mTLSクライアント証明書）',
      ocspStaplingLabel: 'OCSP / CRLピン留め',
      syslogMirrorLabel: 'RFC 5425 TLS 6514ミラー',
      startRealTime: 'リアルタイム開始',
      streamingActive: '配信中',
      forwardBatch: 'バッチ転送',
      forwarding: '転送中...',
      testDestination: 'mTLS検証・転送',
      testing: '検証中...',
      exportRsyslogMtls: 'rsyslog-mtls.conf',
      n8nKicker: 'n8n SOAR自動化 · TLS 1.3 + mTLS + HMAC-SHA-256',
      n8nTitle: 'n8nリアルタイムSIEMファンアウト＆ファイアウォール連携',
      n8nSubtitle: '高重大度SIEMアラートやASNジオフェンス遮断をインポート可能なn8nワークフローへ連携し、IOC拡充・Splunk HEC/QRadar配信・即時封じ込めを自動化します。',
      n8nWebhookUrlLabel: 'n8n HTTPS Webhook URL',
      n8nTriggerModeLabel: 'ワークフロートリガー',
      n8nHmacSigningLabel: 'HMAC-SHA-256署名ヘッダー',
      n8nMtlsClientAuthLabel: 'mTLSクライアント証明書',
      n8nDispatchNow: 'n8nへ送信',
      n8nDispatching: '送信中...',
      n8nExportWorkflow: 'n8nワークフロー出力 (.json)',
      n8nAutoTrigger: '自動トリガー',
      n8nAutoActive: '自動連携中 (15秒)',
      n8nPipelineTitle: 'リアルタイムn8n実行グラフ',
      n8nFanoutTargets: 'アクティブ配信ノード',
    },
    asnGeofencing: {
      tabLabel: 'ASNジオフェンシング',
      kicker: '自律システム境界防御 · BGP RTBH & マルチOS適用',
      title: '地域別ASNジオフェンシング＆高リスク自律システム遮断',
      subtitle: '東欧および東南アジアの高リスク自律システム（ASN）からの送受信トラフィックをOpenBSD PF、Linux nftables/eBPF、BGPルートマップ、n8n/SIEMパイプラインで決定的に遮断します。',
      pushToFleet: 'ファイアウォール群へ即時適用',
      pushing: '同期中...',
      triggerN8nAlert: 'n8n + SIEMアラート発報',
      addRuleButton: 'ASNジオフェンス規則を追加',
      regionEasternEurope: '東欧',
      regionSoutheastAsia: '東南アジア',
      regionAllBlocked: '全対象地域',
      statusEnforcing: '適用中',
      statusPaused: '一時停止',
      activeRulesMetric: '有効ジオフェンス規則',
      blockedAsnsMetric: '遮断対象高リスクASN',
      coveredPrefixesMetric: '適用済みCIDRプレフィックス',
      enforcementTargetMetric: '対象マルチOSファイアウォール',
      multiOsSynthesisTitle: '生成済みマルチOS・BGP遮断ポリシー',
      ruleNamePlaceholder: '規則名（例：高リスクプロキシASN遮断）',
      asnInputPlaceholder: 'カンマ区切りASN（例：AS49505, AS131445）',
      saveRule: '規則を有効化',
      cancel: 'キャンセル',
      autoBlockEngineTitle: '高度自動遮断エンジン（GEO-ASN-EE-SEA-AUTO-01）',
      runAutoBlockProbe: '自動遮断トラフィック検証を実行',
      exportBriefingPdf: 'ベクターPDF出力',
    },
    ebpfBsdHub: {
      tabLabel: 'eBPF・BSD・OpenBGPd',
      kicker: 'オープンソース主権ファイアウォール＆ルータ設計 · ベンダーロックイン脱却',
      title: 'eBPF/XDP・Ubuntu・Debian・OpenBSD（PF/OpenBGPd）・FreeBSD 商用置換ハブ',
      subtitle: 'Linux eBPF/XDP、OpenBSD PF + OpenBGPd + rpki-client + CARP、FreeBSD netmap + IPFW/BIRD2により、Cisco・Juniper・Palo Alto・Fortinet・Check Point等の商用ルータ/ファイアウォールをラインレートで置換します。',
      subTabEbpf: 'eBPF / XDP防御',
      subTabOsMatrix: 'OS比較マトリクス',
      subTabReplacement: '商用置換とTCO試算',
      subTabConfigLab: '本番設定ラボ',
      kpiEbpfDrop: 'eBPF/XDP破棄性能/コア',
      kpiOpenBgpd: 'OpenBGPd標準RPKI ROV',
      kpiHaFailover: 'ステートフルHA切替',
      kpiTcoSavings: '5年間TCO削減率',
      pipelineTitle: 'Linux eBPF / XDP 4層防御・DDoS緩和パイプライン',
      pipelineSubtitle: 'カーネルのsk_buff確保前にNICドライバ内で検証済みバイトコードを実行。',
      stage1Name: 'L1 NICドライバ即時破棄（Native / Offloaded XDP）',
      stage1Desc: 'SYN/UDPフラッドや高リスク地域ASNプレフィックスをO(1) BPF LPM TrieマップでRXリング上で即破棄し、カーネルメモリ枯渇を防ぎます。',
      stage2Name: 'L2 ステートフル検査＆NAT（eBPF TC + nftables）',
      stage2Desc: 'XDPを通過した正常通信に対し、アトミックなnftablesセットとeBPF TCフックでTCP/UDP状態追跡・CGNAT・帯域制御を適用。',
      stage3Name: 'L3 ワークロードZero-Trust＆LSM（Cilium + Tetragon）',
      stage3Desc: 'kube-proxyとiptablesを置換し、IDベースのL3〜L7マイクロセグメンテーションとカーネルLSMによるsyscall強制遮断を実現。',
      stage4Name: 'L4 ゼロコピーIDS/IPS＆FlowSpec（AF_XDP + Suricata）',
      stage4Desc: '不審フローをAF_XDPゼロコピーでSuricataへ渡し、検証済み大容量フローはeBPFバイパス＋BGP FlowSpec/RTBHへ連携します。',
      benchmarkTitle: 'DDoS耐性・パケット処理ベンチマーク比較',
      benchmarkSubtitle: '攻撃下の正常スループット維持率（Native eBPF/XDP vs nftables vs iptables）。',
      benchSynFlood: 'TCP SYNフラッド',
      benchSynSummary: '高負荷SYNフラッド時、nftablesはsk_buff/conntrack負荷で約33%低下するのに対し、Native eBPF/XDPは約95%のスループットを維持します。',
      benchUdpAmp: 'UDP増幅攻撃',
      benchUdpSummary: 'NICドライバ内のXDP_DROPがSoftIRQ前にコアあたり26〜40 Mppsを破棄し、Ubuntu/DebianエッジのCPU枯渇を防止。',
      benchMalformed: '高リスクASN/Bogon攻撃',
      benchMalformedSummary: 'BPF_MAP_TYPE_LPM_TRIEにより東欧・東南アジア高リスクASNのCIDR照合をO(1)・CPU負荷5%未満で実行。',
      benchL7Syscall: 'L7コンテナ/Syscall防御',
      benchL7Summary: '従来L3/L4ファイアウォールでは不可視のexecve悪用を、Cilium + Tetragon eBPF LSMがカーネル内で即時遮断。',
      osUbuntuRole: 'クラウドネイティブ境界・Kubernetes Zero-Trust・100GbE eBPF/XDP DDoSスクラビング',
      osUbuntuS1: '最新HWE Linux 6.8+カーネルでIntel ice/ixgbe・Mellanox mlx5のNative/Offloaded XDPを完全サポート。',
      osUbuntuS2: 'Cilium・Tetragon・FRRouting・BIRD 2・Suricata AF_XDPと10年間ESMセキュリティ更新を提供。',
      osUbuntuS3: '汎用x86_64/ARM64サーバ上でPalo Alto PAN-OS、Cisco Firepower、商用DDoS専用機を置換。',
      osDebianRole: '最小構成ハードニング済みWANルータ・主権アプライアンス・VyOS基盤',
      osDebianS1: '再現可能ビルド、極小攻撃面、高いABI安定性、商用テレメトリゼロの透明性。',
      osDebianS2: 'VyOSや通信事業者向けFRR/BIRD2ルータの基盤として、アトミックnftablesと50ms未満BFD切替を提供。',
      osDebianS3: 'Cisco ASR/IOS-XE WANエッジルータや商用SD-WANアプライアンスの置換に最適。',
      osOpenBsdRole: '超高堅牢BGPエッジルータ・ステートフルHAファイアウォール・IXPルートサーバ',
      osOpenBsdS1: 'PF・OpenBGPd・rpki-client・OpenOSPFD・CARP・pfsync・relayd・ikedをベースOSで統合監査。',
      osOpenBsdS2: 'pledge(2)とunveil(2)による厳格な権限分離がリモート脆弱性の影響範囲を極小化。',
      osOpenBsdS3: '平文/etc/pf.confと/etc/bgpd.confのGitOps管理でCisco・Fortinet・Check Pointを置換。',
      osFreeBsdRole: '100GbEマルチコアキャリア・ルータ・高速CGNAT・仮想VNETファイアウォール',
      osFreeBsdS1: 'SMP最適化PF・IPFW/dummynetとnetmapゼロコピーI/O（14.88+ Mpps）が超高スループットを実現。',
      osFreeBsdS2: 'VNET Jailによるマルチテナント経路分離とZFSブート環境による即時ロールバックを提供。',
      osFreeBsdS3: 'BSDRP・OPNsenseの基盤としてJuniper MX/SRXや高額40〜100GbE UTMライセンス機を置換。',
      replacesLabel: '置換対象',
      fieldDataplane: 'カーネルデータプレーン＆FW',
      fieldRouting: 'ルーティング＆RPKI検証',
      fieldHa: '高可用性＆フェイルオーバー',
      fieldSecurity: '堅牢化＆分離機構',
      keyStrengthsTitle: '本番導入における主要メリット',
      replacementMatrixTitle: '商用ファイアウォール＆ルータ置換ブループリント',
      colCommercial: '商用アプライアンス',
      colCategory: '用途',
      colReplacement: 'オープンソース置換スタック',
      colAdvantages: 'アーキテクチャ＆セキュリティ優位性',
      colSavings: '5年削減率',
      catEdgeRouter: 'BGPエッジルータ',
      catCarrierFw: 'キャリア境界/CGNAT',
      catNgfw: 'エンタープライズNGFW',
      catPerimeterHa: 'ステートフルHA境界',
      catDdosScrubber: 'DDoS専用緩和機',
      catIxpRs: 'IXPルートサーバ',
      repCiscoWhy: '帯域課金ライセンスを撤廃。標準rpki-client ROV＋権限分離OpenBGPdまたはFRR ECMP/IS-ISを実現。',
      repJuniperWhy: 'FreeBSD netmap + SMP PF/IPFW + BIRD2により汎用サーバで40〜100GbE転送とZFSロールバックを実現。',
      repPaloAltoWhy: 'eBPF/XDP + nftables + Suricata AF_XDP + Cilium Tetragonが契約縛りなしでL3〜L7とカーネルを防御。',
      repFortinetWhy: '監査済みOpenBSD PF + CARP/pfsyncが商用SSL-VPN脆弱性を回避しつつ15ms未満のHA切替を実現。',
      repDdosWhy: 'Intel E810 / ConnectX-6のXDP_DROPが26〜40 Mpps/コア破棄＋BGP FlowSpec（RFC 8955）自動通知。',
      repIxpWhy: 'OpenBGPd + rpki-client + bgplgd（またはBIRD 2）が欧州主要IXPでミリ秒単位のRPKI不正遮断を実行。',
      tcoCalculatorTitle: '5年間TCO比較シミュレータ（商用機 vs オープンソース）',
      tcoCommercialTotal: '商用機5年総額（初期＋保守ライセンス）',
      tcoOssTotal: 'OSS 5年総額（汎用サーバ＋運用）',
      tcoNetSavings: '5年間純削減コスト',
      configLabTitle: '本番投入向け設定コードラボ',
      referencesTitle: 'RFC標準・学術DOI・技術専門書',
    },
    threatCard: {
      expandForensics: 'フォレンジック詳細',
      collapseForensics: '詳細を閉じる',
      forensicNotesTitle: 'フォレンジックIOCテレメトリ詳細',
      firstSeenLabel: '初回検知 (UTC)',
      lastUpdatedLabel: '最終更新',
      coordinatesLabel: '座標・リージョン',
      targetSectorLabel: '標的セクター',
      attributionLabel: '帰属根拠',
      allCvesLabel: '関連CVE',
      containmentHintLabel: '境界防御・SIEM照会',
      shareJson: 'JSON共有',
      sharedJson: 'JSON出力済',
      blockIoc: 'IOC遮断',
      blocked: '遮断済',
      updatedTag: '更新済',
      confidenceSuffix: '% 信頼度',
      asNumberLabel: 'AS番号',
      originCountryLabel: '発信国',
      inspectBtn: '詳細調査',
      shareJsonTooltip: 'この脅威カードを整形済みJSONサマリーとして出力',
      filterByPrefix: 'フィードを絞り込み:',
      unattributedAsn: '未帰属ASN',
      quickSearchPlaceholder: 'AS番号（例: AS49505）または国名（例: Russia, VN, CN）で即時絞り込み...',
      severityAll: '深刻度: すべて',
      severityCritHigh: '重大 + 高リスク',
      severityCritical: '重大のみ',
      severityHigh: '高のみ',
      severityMedium: '中のみ',
      asnAll: 'ASNジオフェンス: 全ASN',
      asnHighRiskOnly: '高リスクEE/SEA ASNのみ',
      countrySortLabel: '国',
      severitySortLabel: '深刻度',
      telemetryFingerprintLabel: 'フォレンジック指紋',
      triTeamAlignmentTitle: 'Red・Blue・Purple チームリアルタイム連携',
      redTeamActionLabel: 'Redチーム エミュレーション',
      blueTeamActionLabel: 'Blueチーム 検知・遮断ルール',
      purpleTeamActionLabel: 'Purpleチーム 検知ギャップ検証',
      syncTeamsBtn: 'Red / Blue / Purpleへ同期',
      teamsSyncedBtn: '3チーム同期済',
      broadcastTeamsBtn: '絞込結果をR/B/Pチームへ配信',
      autoSyncTeamsLabel: '高深刻度をR/B/Pへ自動同期',
      triTeamStatusPending: '待機中',
      triTeamStatusEmulated: '検証済',
      triTeamStatusContained: '封じ込め済',
      triTeamStatusVerified: 'ギャップ解消',
      triTeamLiveCountLabel: '件がRed・Blue・Purpleで同期中',
      frameworkCrosswalkTitle: 'MITRE ATT&CK × NIST CSF 2.0 × SP 800-53 × EBIOS-RM',
      mitreMatrixLabel: 'MITREマトリクス',
      nistCsfLabel: 'NIST CSF 2.0',
      nist80053Label: 'NIST SP 800-53',
      ebiosRmLabel: 'ANSSI EBIOS-RM',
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
