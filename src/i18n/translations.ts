import React, { createContext, useContext, useState } from 'react';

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
      sandbox: string;
      training: string;
      dora_compliance: string;
      legal_vault: string;
      chain_of_custody: string;
      six_sigma_qc: string;
      crisis_sectors: string;
      health: string;
      green_dc: string;
      knowledge: string;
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
        hardware_audit: 'Physical Hardware Audit',
        predictive: 'Predictive AI',
        soar: 'AI SOAR Playbooks',
        sandbox: 'Virtual Sandbox',
        training: 'Model Training',
        dora_compliance: 'DORA CISO Dashboard',
        legal_vault: 'Legal Evidence Vault',
        chain_of_custody: 'Chain of Custody',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Critical Crisis & SQL PITR',
        health: 'Health & DORA Locker',
        green_dc: 'Green Data Center',
        knowledge: 'Research & Glossary',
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
      kicker: 'Sovereign EDR/XDR · Post-Quantum Cryptography · Green Datacenter Defense',
      headline: 'Post-quantum security and microsegmentation from corporate IT to liquid-cooled datacenters and OT/ICS.',
      subheadline:
        'AegisCore unifies kernel-level EDR, NIST FIPS 203/204/205 post-quantum cryptography, real-time CISA KEV correlation, ISO/IEC 30134 green datacenter telemetry, and multi-OS perimeter firewalls for NIST, NIS2, ANSSI, PCI-DSS v4.0.1, and DORA compliance.',
      primaryCta: 'Launch Live SOC Console',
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
      exportReport: 'Exporter',
      threatSweep: 'Scan Menaces',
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
        sandbox: 'Bac à Sable',
        training: 'Entraînement IA',
        dora_compliance: 'Tableau CISO DORA',
        legal_vault: 'Coffre Preuves Légales',
        chain_of_custody: 'Chaîne de Conservation',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Crises Critiques & SQL PITR',
        health: 'Santé & Coffre DORA',
        green_dc: 'Datacenter Vert',
        knowledge: 'Recherche & Glossaire',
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
      kicker: 'EDR/XDR Souverain · Cryptographie Post-Quantique · Datacenters Durables',
      headline: 'Sécurité post-quantique et microsegmentation de l’IT d’entreprise aux datacenters refroidis par liquide et à l’OT/ICS.',
      subheadline:
        'AegisCore unifie l’EDR noyau, la cryptographie post-quantique NIST FIPS 203/204/205, le flux temps réel CISA KEV, la télémétrie énergétique ISO/IEC 30134 et les pare-feux multi-OS pour NIST, NIS2, ANSSI, PCI-DSS v4.0.1 et DORA.',
      primaryCta: 'Lancer la Console SOC',
      secondaryCta: 'Livres Blancs & Glossaire',
      imageCaptionTitle: 'Plan de Commande Souverain · Zero-Trust sur 4 Domaines',
      imageCaptionBody:
        'Campus IT, Datacenters Spine-Leaf refroidis par liquide (PUE 1,14), DMZ Industrielle et cellules OT/ICS Purdue L0–L3.',
    },
    sections: {
      microsegKicker: 'Microsegmentation Zero-Trust sur 4 Domaines',
      microsegTitle: 'Aucun angle mort entre l’IT d’entreprise, les Datacenters souverains et l’OT/ICS.',
      pqcKicker: 'Sécurité Post-Quantique (NIST FIPS 203 / 204 / 205 & ANSSI)',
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
      exportReport: 'Bericht',
      threatSweep: 'Bedrohungsscan',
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
        cti_maps: 'CTI-Bedrohungskarten',
        infra_status: 'Infra-Status (Sat/Glas)',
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
        hardware_audit: 'Physisches Hardware-Audit',
        predictive: 'Prädiktive KI',
        soar: 'KI-SOAR-Playbooks',
        sandbox: 'Virtuelle Sandbox',
        training: 'Modelltraining',
        dora_compliance: 'DORA CISO-Dashboard',
        legal_vault: 'Rechtsbeweis-Tresor',
        chain_of_custody: 'Beweismittelkette',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Krisensektoren & SQL PITR',
        health: 'Systemstatus & DORA',
        green_dc: 'Grünes Rechenzentrum',
        knowledge: 'Forschung & Glossar',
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
      kicker: 'Souveränes EDR/XDR · Post-Quanten-Kryptographie · Grüne Rechenzentren',
      headline: 'Post-Quanten-Sicherheit und Mikrosegmentierung von Unternehmens-IT bis zu flüssigkeitsgekühlten Rechenzentren und OT/ICS.',
      subheadline:
        'AegisCore vereint Kernel-EDR, NIST FIPS 203/204/205 Post-Quanten-Kryptographie, Live-CISA-KEV-Abgleich, ISO/IEC-30134-Energietelemetrie und Multi-OS-Firewalls für NIST, NIS2, ANSSI, PCI-DSS v4.0.1 und DORA.',
      primaryCta: 'Live SOC-Konsole starten',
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
      exportReport: 'Exportar',
      threatSweep: 'Escaneo',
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
        hardware_audit: 'Auditoría Hardware Físico',
        predictive: 'IA Predictiva',
        soar: 'Playbooks SOAR',
        sandbox: 'Sandbox Virtual',
        training: 'Entrenamiento IA',
        dora_compliance: 'Panel CISO DORA',
        legal_vault: 'Bóveda de Pruebas Legales',
        chain_of_custody: 'Cadena de Custodia',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: 'Crisis Críticas y SQL PITR',
        health: 'Salud y DORA',
        green_dc: 'Centro de Datos Verde',
        knowledge: 'Investigación y Glosario',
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
      kicker: 'EDR/XDR Soberano · Criptografía Post-Cuántica · Centros de Datos Sostenibles',
      headline: 'Seguridad post-cuántica y microsegmentación desde TI corporativa hasta centros de datos refrigerados por líquido y OT/ICS.',
      subheadline:
        'AegisCore unifica EDR a nivel de kernel, criptografía post-cuántica NIST FIPS 203/204/205, inteligencia CISA KEV en tiempo real, telemetría verde ISO/IEC 30134 y firewalls multi-OS para NIST, NIS2, ANSSI, PCI-DSS v4.0.1 y DORA.',
      primaryCta: 'Iniciar Consola SOC',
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
    },
  },
  ja: {
    nav: {
      architecture: 'アーキテクチャ',
      pqcCompliance: 'PQC・規制',
      greenDc: 'グリーンDC',
      research: '論文・用語',
      investorsBilling: '投資家・料金',
      openConsole: 'SOCコンソール',
      website: '公式サイト',
      exportReport: 'レポート',
      threatSweep: '脅威スキャン',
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
        cti_maps: 'CTI脅威マップ',
        infra_status: 'インフラ稼働',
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
        hardware_audit: '物理ハードウェア監査 (SBOM)',
        predictive: '予測AI',
        soar: 'AI SOAR',
        sandbox: '仮想サンドボックス',
        training: 'モデル学習',
        dora_compliance: 'DORA CISOダッシュボード',
        legal_vault: '法的証拠保管庫',
        chain_of_custody: '証拠保全チェーン',
        six_sigma_qc: 'Six Sigma QC (Cp/Cpk)',
        crisis_sectors: '重要インフラ危機・SQL PITR',
        health: '稼働・DORA保管庫',
        green_dc: 'グリーンDC',
        knowledge: '研究・用語集',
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
      kicker: 'ソブリンEDR/XDR · 耐量子暗号(PQC) · グリーンデータセンター防御',
      headline: '企業ITから液冷データセンター・OT/ICSまでを貫く耐量子セキュリティとマイクロセグメンテーション。',
      subheadline:
        'AegisCoreは、カーネルEDR、NIST FIPS 203/204/205耐量子暗号、リアルタイムCISA KEV連携、ISO/IEC 30134環境テレメトリ、マルチOSファイアウォールを統合し、NIST・NIS2・ANSSI・PCI-DSS v4.0.1・DORA準拠を実現します。',
      primaryCta: 'ライブSOCコンソールを起動',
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
    },
  },
};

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

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLang] = useState<LanguageCode>('en');
  return React.createElement(
    I18nContext.Provider,
    { value: { lang, setLang, t: TRANSLATIONS[lang] } },
    children
  );
};

export const useI18n = () => useContext(I18nContext);
