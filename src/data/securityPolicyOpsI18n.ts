import { LanguageCode } from '../i18n/translations';

export type LocalizedText = Record<LanguageCode, string>;

export type PolicyControlStatus = 'compliant' | 'deviation' | 'scheduled';
export type DerogationStatus = 'pending' | 'approved_conditions' | 'rejected' | 'revoked';
export type McoTicketStatus = 'open' | 'in_progress' | 'resolved';
export type AuditRemediationStatus = 'open' | 'in_remediation' | 'verified_closed';
export type TechWatchAdoption = 'adopt' | 'pilot' | 'monitor';
export type ArchitectureStage = 'hld' | 'lld' | 'build' | 'run';

export interface SecurityPolicyDomainItem {
  id: string;
  code: string;
  title: LocalizedText;
  scope: LocalizedText;
  frameworkRef: string;
  enforced: boolean;
  compliancePct: number;
  lastVerified: string;
}

export interface Level1ControlItem {
  id: string;
  code: string;
  title: LocalizedText;
  description: LocalizedText;
  frequency: 'weekly' | 'monthly' | 'quarterly';
  owner: LocalizedText;
  status: PolicyControlStatus;
  lastRunDate: string;
  evidenceSummary: LocalizedText;
}

export interface PolicyDerogationItem {
  id: string;
  reference: string;
  title: LocalizedText;
  policyClause: string;
  requester: LocalizedText;
  businessJustification: LocalizedText;
  compensatingControls: LocalizedText;
  riskLevel: 'critical' | 'high' | 'medium';
  expiryDate: string;
  status: DerogationStatus;
}

export interface McoInfrastructureItem {
  id: string;
  assetName: string;
  category: 'firewall' | 'load_balancer' | 'lan_datacenter' | 'siem_pam';
  vendorStack: string;
  uptimePct: number;
  openIncidents: number;
  activeTicketTitle: LocalizedText;
  activityType: 'monitoring' | 'incident_problem' | 'install_config';
  ticketStatus: McoTicketStatus;
  slaTarget: string;
}

export interface AuditFindingItem {
  id: string;
  auditCode: string;
  auditType: 'internal' | 'external';
  auditorBody: LocalizedText;
  recommendation: LocalizedText;
  framework: string;
  severity: 'critical' | 'high' | 'medium';
  dueDate: string;
  progressPct: number;
  status: AuditRemediationStatus;
}

export interface SecurityGuideItem {
  id: string;
  docCode: string;
  version: string;
  title: LocalizedText;
  audience: LocalizedText;
  summary: LocalizedText;
  keyClauses: Record<LanguageCode, string[]>;
  reviewCycle: LocalizedText;
  published: boolean;
}

export interface InnovationProposalItem {
  id: string;
  title: LocalizedText;
  domain: LocalizedText;
  securityGain: LocalizedText;
  qualityGain: LocalizedText;
  performanceGain: LocalizedText;
  opexImpact: LocalizedText;
  endorsed: boolean;
}

export interface TechWatchItem {
  id: string;
  topic: LocalizedText;
  category: LocalizedText;
  assessment: LocalizedText;
  recommendation: LocalizedText;
  adoption: TechWatchAdoption;
  updatedDate: string;
}

export interface ArchitectureDeliveryItem {
  id: string;
  code: string;
  title: LocalizedText;
  stack: string;
  referentRole: LocalizedText;
  deliverable: LocalizedText;
  stage: ArchitectureStage;
}

export interface TechnicalTeamTrack {
  id: string;
  teamName: LocalizedText;
  leadScope: LocalizedText;
  activeObjective: LocalizedText;
  membersCount: number;
  slaHealthPct: number;
  completedTasks: number;
  totalTasks: number;
}

export interface ToolEnvironmentEntry {
  id: string;
  name: string;
  domain: 'firewall' | 'load_balancing' | 'datacenter_lan' | 'governance_ops';
  proficiency: 'expert' | 'practitioner' | 'foundation';
  operationalRole: LocalizedText;
  environmentScope: LocalizedText;
}

export interface SecurityPolicyOpsUiStrings {
  pageTitle: string;
  pageSubtitle: string;
  exportJsonBtn: string;
  exportJsonSuccess: string;
  resetDemoBtn: string;
  kpiPolicyCompliance: string;
  kpiL1Controls: string;
  kpiPendingDerogations: string;
  kpiMcoAvailability: string;
  kpiAuditRemediation: string;
  kpiGuidesPublished: string;
  tabs: {
    policy_controls: string;
    derogations: string;
    mco_audits: string;
    guides_advisory: string;
    arch_teams_tools: string;
  };
  sections: {
    policyApplicationTitle: string;
    policyApplicationDesc: string;
    l1ControlsTitle: string;
    l1ControlsDesc: string;
    derogationsTitle: string;
    derogationsDesc: string;
    newDerogationTitle: string;
    mcoTitle: string;
    mcoDesc: string;
    auditsTitle: string;
    auditsDesc: string;
    guidesTitle: string;
    guidesDesc: string;
    referentInnovationTitle: string;
    referentInnovationDesc: string;
    techWatchTitle: string;
    techWatchDesc: string;
    architectureTitle: string;
    architectureDesc: string;
    teamLeadershipTitle: string;
    teamLeadershipDesc: string;
    toolsEnvTitle: string;
    toolsEnvDesc: string;
  };
  filters: {
    all: string;
    weekly: string;
    monthly: string;
    quarterly: string;
    internal: string;
    external: string;
    firewall: string;
    loadBalancing: string;
    datacenterLan: string;
    governanceOps: string;
    searchPlaceholder: string;
  };
  statuses: {
    enforced: string;
    reviewNeeded: string;
    compliant: string;
    deviation: string;
    scheduled: string;
    pending: string;
    approved_conditions: string;
    rejected: string;
    revoked: string;
    open: string;
    in_progress: string;
    resolved: string;
    in_remediation: string;
    verified_closed: string;
    adopt: string;
    pilot: string;
    monitor: string;
    published: string;
    draft: string;
    endorsed: string;
    proposed: string;
    expert: string;
    practitioner: string;
    foundation: string;
    critical: string;
    high: string;
    medium: string;
    monitoring: string;
    incident_problem: string;
    install_config: string;
  };
  actions: {
    verifyPolicy: string;
    markCompliant: string;
    flagDeviation: string;
    approveWithConditions: string;
    rejectDerogation: string;
    revokeDerogation: string;
    addDerogation: string;
    submitDerogation: string;
    cancel: string;
    advanceTicket: string;
    advanceRemediation: string;
    copyStandard: string;
    copied: string;
    toggleEndorse: string;
    cycleAdoption: string;
    advanceStage: string;
    completeMilestone: string;
    openModule: string;
  };
  labels: {
    framework: string;
    lastVerified: string;
    owner: string;
    frequency: string;
    evidence: string;
    policyClause: string;
    requester: string;
    justification: string;
    compensatingControls: string;
    expiryDate: string;
    riskLevel: string;
    uptime: string;
    sla: string;
    dueDate: string;
    progress: string;
    securityGain: string;
    qualityGain: string;
    performanceGain: string;
    opexImpact: string;
    referentScope: string;
    deliverable: string;
    members: string;
    sprintProgress: string;
    slaHealth: string;
    proficiency: string;
    environment: string;
    noMatches: string;
    resetFilters: string;
    newDerogationTitleLabel: string;
    newDerogationClauseLabel: string;
    newDerogationRequesterLabel: string;
    newDerogationJustificationLabel: string;
    newDerogationCompensatingLabel: string;
    newDerogationExpiryLabel: string;
  };
}

export const SECURITY_POLICY_OPS_UI: Record<LanguageCode, SecurityPolicyOpsUiStrings> = {
  fr: {
    pageTitle: 'Gouvernance PSSI, Contrôles Niveau 1, MCO, Audits & Architecture Technique',
    pageSubtitle:
      'Pilotage unifié de la politique de sécurité, instruction des dérogations, maintien en conditions opérationnelles des infrastructures, remédiation d’audits, guides de sécurité, veille technologique et conduite d’équipes.',
    exportJsonBtn: 'Exporter Dossier JSON',
    exportJsonSuccess: 'Dossier exporté',
    resetDemoBtn: 'Réinitialiser l’état',
    kpiPolicyCompliance: 'Application PSSI',
    kpiL1Controls: 'Contrôles Niveau 1 conformes',
    kpiPendingDerogations: 'Dérogations à instruire',
    kpiMcoAvailability: 'Disponibilité MCO sécurité',
    kpiAuditRemediation: 'Recommandations clôturées',
    kpiGuidesPublished: 'Guides & standards publiés',
    tabs: {
      policy_controls: 'PSSI & Contrôles Niveau 1',
      derogations: 'Dérogations PSSI',
      mco_audits: 'MCO Infrastructures & Audits',
      guides_advisory: 'Guides, Référent, Innovation & Veille',
      arch_teams_tools: 'Architectures, Pilotage & Outils',
    },
    sections: {
      policyApplicationTitle: 'Mise en application de la Politique de Sécurité (PSSI)',
      policyApplicationDesc:
        'Déclinaison opérationnelle des exigences de sécurité sur l’ensemble du périmètre réseau, identité, cloud et datacenter.',
      l1ControlsTitle: 'Contrôles périodiques de Niveau 1',
      l1ControlsDesc:
        'Exécution et traçabilité des vérifications périodiques (hebdomadaires, mensuelles et trimestrielles) de conformité PSSI.',
      derogationsTitle: 'Validation et instruction des dérogations PSSI',
      derogationsDesc:
        'Instruction des demandes contrevenant à la Politique de Sécurité, validation des mesures compensatoires et suivi d’expiration.',
      newDerogationTitle: 'Instruire une nouvelle demande de dérogation',
      mcoTitle: 'Maintien en Conditions Opérationnelles (MCO) des infrastructures de sécurité',
      mcoDesc:
        'Supervision continue, prise en charge et résolution des incidents/problèmes, installation et configuration des équipements.',
      auditsTitle: 'Participation aux audits (internes / externes) & remédiation',
      auditsDesc:
        'Suivi des constats d’audits internes et externes, mise en application des recommandations et demandes de remise en conformité.',
      guidesTitle: 'Rédaction de guides et standards de sécurité',
      guidesDesc:
        'Référentiels de durcissement, standards techniques et guides opérationnels mis à disposition des équipes d’intégration et d’exploitation.',
      referentInnovationTitle: 'Positionnement Référent & Solutions Innovantes',
      referentInnovationDesc:
        'Préconisation de solutions de sécurité visant l’amélioration simultanée de la sécurité, de la qualité, des performances et des coûts d’exploitation.',
      techWatchTitle: 'Veille technologique & préconisations',
      techWatchDesc:
        'Évaluation continue des technologies émergentes, maturation des usages et recommandation de trajectoires d’adoption.',
      architectureTitle: 'Définition et mise en œuvre d’architectures techniques',
      architectureDesc:
        'Conception HLD/LLD, validation d’implémentation et déploiement d’architectures réseau et sécurité haute disponibilité.',
      teamLeadershipTitle: 'Pilotage d’équipes techniques',
      teamLeadershipDesc:
        'Coordination des équipes ingénierie, exploitation MCO et conformité, suivi de la charge et des engagements de service.',
      toolsEnvTitle: 'Outils & Environnement technique',
      toolsEnvDesc:
        'Cartographie des technologies maîtrisées, périmètres d’exploitation et niveaux d’expertise par domaine.',
    },
    filters: {
      all: 'Tous',
      weekly: 'Hebdomadaire',
      monthly: 'Mensuel',
      quarterly: 'Trimestriel',
      internal: 'Audit interne',
      external: 'Audit externe',
      firewall: 'Pare-feu',
      loadBalancing: 'Répartition de charge',
      datacenterLan: 'LAN Datacenter',
      governanceOps: 'Gouvernance & Exploitation',
      searchPlaceholder: 'Rechercher un contrôle, un standard, un outil…',
    },
    statuses: {
      enforced: 'Appliquée',
      reviewNeeded: 'Revue requise',
      compliant: 'Conforme',
      deviation: 'Écart détecté',
      scheduled: 'Planifié',
      pending: 'En instruction',
      approved_conditions: 'Validée sous conditions',
      rejected: 'Refusée',
      revoked: 'Révoquée',
      open: 'Ouvert',
      in_progress: 'En cours',
      resolved: 'Résolu',
      in_remediation: 'En remédiation',
      verified_closed: 'Clôturée & vérifiée',
      adopt: 'Adopter',
      pilot: 'Piloter',
      monitor: 'Surveiller',
      published: 'Publié',
      draft: 'Brouillon',
      endorsed: 'Préconisée',
      proposed: 'À l’étude',
      expert: 'Niveau expert',
      practitioner: 'Pratique confirmée',
      foundation: 'Notions opérationnelles',
      critical: 'Critique',
      high: 'Élevé',
      medium: 'Moyen',
      monitoring: 'Supervision',
      incident_problem: 'Incident / Problème',
      install_config: 'Installation & Configuration',
    },
    actions: {
      verifyPolicy: 'Basculer vérification',
      markCompliant: 'Valider conforme',
      flagDeviation: 'Signaler écart',
      approveWithConditions: 'Valider sous conditions',
      rejectDerogation: 'Refuser',
      revokeDerogation: 'Révoquer',
      addDerogation: 'Nouvelle dérogation',
      submitDerogation: 'Enregistrer la demande',
      cancel: 'Annuler',
      advanceTicket: 'Avancer le statut',
      advanceRemediation: 'Faire progresser',
      copyStandard: 'Copier le standard',
      copied: 'Copié',
      toggleEndorse: 'Préconiser',
      cycleAdoption: 'Changer décision',
      advanceStage: 'Phase suivante',
      completeMilestone: 'Valider un livrable',
      openModule: 'Ouvrir le module associé',
    },
    labels: {
      framework: 'Référentiel',
      lastVerified: 'Dernière vérification',
      owner: 'Responsable',
      frequency: 'Périodicité',
      evidence: 'Preuve de contrôle',
      policyClause: 'Clause PSSI impactée',
      requester: 'Demandeur',
      justification: 'Justification métier',
      compensatingControls: 'Mesures compensatoires exigées',
      expiryDate: 'Échéance',
      riskLevel: 'Risque',
      uptime: 'Disponibilité',
      sla: 'Engagement SLA',
      dueDate: 'Échéance cible',
      progress: 'Avancement',
      securityGain: 'Gain sécurité',
      qualityGain: 'Gain qualité',
      performanceGain: 'Performance',
      opexImpact: 'Coûts d’exploitation',
      referentScope: 'Rôle de référent',
      deliverable: 'Livrable clé',
      members: 'Ingénieurs',
      sprintProgress: 'Livrables validés',
      slaHealth: 'Respect SLA',
      proficiency: 'Maîtrise',
      environment: 'Périmètre opérationnel',
      noMatches: 'Aucun élément ne correspond aux filtres sélectionnés.',
      resetFilters: 'Réinitialiser les filtres',
      newDerogationTitleLabel: 'Objet de la dérogation',
      newDerogationClauseLabel: 'Clause PSSI concernée',
      newDerogationRequesterLabel: 'Équipe demandeuse',
      newDerogationJustificationLabel: 'Justification opérationnelle',
      newDerogationCompensatingLabel: 'Mesures compensatoires',
      newDerogationExpiryLabel: 'Date d’expiration',
    },
  },
  en: {
    pageTitle: 'Security Policy Governance, Level-1 Controls, MCO, Audits & Technical Architecture',
    pageSubtitle:
      'Unified command center for security policy enforcement, exception instruction, security infrastructure MCO, internal and external audit remediation, standards authoring, technology watch, and technical team leadership.',
    exportJsonBtn: 'Export JSON Dossier',
    exportJsonSuccess: 'Dossier exported',
    resetDemoBtn: 'Reset state',
    kpiPolicyCompliance: 'Policy Enforcement',
    kpiL1Controls: 'Level-1 Controls Compliant',
    kpiPendingDerogations: 'Pending Waivers',
    kpiMcoAvailability: 'Security MCO Uptime',
    kpiAuditRemediation: 'Audit Findings Closed',
    kpiGuidesPublished: 'Published Standards',
    tabs: {
      policy_controls: 'Policy & Level-1 Controls',
      derogations: 'Policy Waivers',
      mco_audits: 'Infrastructure MCO & Audits',
      guides_advisory: 'Standards, Advisory, Innovation & Watch',
      arch_teams_tools: 'Architecture, Team Leadership & Tools',
    },
    sections: {
      policyApplicationTitle: 'Security Policy Application & Enforcement',
      policyApplicationDesc:
        'Operational enforcement of corporate security policy requirements across perimeter, identity, cloud, and datacenter environments.',
      l1ControlsTitle: 'Periodic Level-1 Security Policy Controls',
      l1ControlsDesc:
        'Execution and traceability of recurring weekly, monthly, and quarterly Level-1 policy compliance checks.',
      derogationsTitle: 'Security Policy Waiver Instruction & Validation',
      derogationsDesc:
        'Formal review of exceptions deviating from security policy, compensating control validation, and expiration tracking.',
      newDerogationTitle: 'Instruct a New Policy Waiver Request',
      mcoTitle: 'Security Infrastructure Operational Maintenance (MCO)',
      mcoDesc:
        'Continuous monitoring, incident and problem handling and resolution, plus appliance installation and configuration.',
      auditsTitle: 'Internal & External Audits and Compliance Remediation',
      auditsDesc:
        'Participation in internal and external audits, execution of audit recommendations, and compliance restoration tracking.',
      guidesTitle: 'Security Guides & Standards Authoring',
      guidesDesc:
        'Hardening baselines, technical standards, and operational security guides maintained for delivery and run teams.',
      referentInnovationTitle: 'Implementation Authority & Innovative Solutions',
      referentInnovationDesc:
        'Security solution recommendations designed to jointly elevate security posture, quality, performance, and operating costs.',
      techWatchTitle: 'Technology Watch & Security Recommendations',
      techWatchDesc:
        'Continuous assessment of emerging security technologies and actionable adoption guidance.',
      architectureTitle: 'Technical Architecture Definition & Implementation',
      architectureDesc:
        'HLD/LLD design, implementation sign-off, and delivery of resilient network and security architectures.',
      teamLeadershipTitle: 'Technical Team Leadership & Coordination',
      teamLeadershipDesc:
        'Steering engineering, MCO run operations, and compliance specialists across delivery milestones and SLA targets.',
      toolsEnvTitle: 'Tools & Operational Environment',
      toolsEnvDesc:
        'Technology stack inventory, operational scope, and proficiency levels across security and datacenter domains.',
    },
    filters: {
      all: 'All',
      weekly: 'Weekly',
      monthly: 'Monthly',
      quarterly: 'Quarterly',
      internal: 'Internal Audit',
      external: 'External Audit',
      firewall: 'Firewall',
      loadBalancing: 'Load Balancing',
      datacenterLan: 'Datacenter LAN',
      governanceOps: 'Governance & Ops',
      searchPlaceholder: 'Search a control, standard, or tool…',
    },
    statuses: {
      enforced: 'Enforced',
      reviewNeeded: 'Review needed',
      compliant: 'Compliant',
      deviation: 'Deviation flagged',
      scheduled: 'Scheduled',
      pending: 'Under review',
      approved_conditions: 'Approved with conditions',
      rejected: 'Rejected',
      revoked: 'Revoked',
      open: 'Open',
      in_progress: 'In progress',
      resolved: 'Resolved',
      in_remediation: 'In remediation',
      verified_closed: 'Verified closed',
      adopt: 'Adopt',
      pilot: 'Pilot',
      monitor: 'Monitor',
      published: 'Published',
      draft: 'Draft',
      endorsed: 'Recommended',
      proposed: 'Under evaluation',
      expert: 'Expert level',
      practitioner: 'Hands-on practitioner',
      foundation: 'Working concepts',
      critical: 'Critical',
      high: 'High',
      medium: 'Medium',
      monitoring: 'Monitoring',
      incident_problem: 'Incident / Problem',
      install_config: 'Install & Configure',
    },
    actions: {
      verifyPolicy: 'Toggle verification',
      markCompliant: 'Mark compliant',
      flagDeviation: 'Flag deviation',
      approveWithConditions: 'Approve with conditions',
      rejectDerogation: 'Reject',
      revokeDerogation: 'Revoke',
      addDerogation: 'New waiver request',
      submitDerogation: 'Submit waiver',
      cancel: 'Cancel',
      advanceTicket: 'Advance status',
      advanceRemediation: 'Advance progress',
      copyStandard: 'Copy standard',
      copied: 'Copied',
      toggleEndorse: 'Recommend',
      cycleAdoption: 'Change stance',
      advanceStage: 'Next stage',
      completeMilestone: 'Complete deliverable',
      openModule: 'Open linked module',
    },
    labels: {
      framework: 'Framework',
      lastVerified: 'Last verified',
      owner: 'Owner',
      frequency: 'Cadence',
      evidence: 'Control evidence',
      policyClause: 'Impacted policy clause',
      requester: 'Requester',
      justification: 'Business justification',
      compensatingControls: 'Mandatory compensating controls',
      expiryDate: 'Expiration',
      riskLevel: 'Risk',
      uptime: 'Availability',
      sla: 'SLA target',
      dueDate: 'Target due date',
      progress: 'Progress',
      securityGain: 'Security gain',
      qualityGain: 'Quality gain',
      performanceGain: 'Performance',
      opexImpact: 'Operating cost impact',
      referentScope: 'Authority role',
      deliverable: 'Key deliverable',
      members: 'Engineers',
      sprintProgress: 'Deliverables completed',
      slaHealth: 'SLA adherence',
      proficiency: 'Proficiency',
      environment: 'Operational scope',
      noMatches: 'No items match the current filters.',
      resetFilters: 'Reset filters',
      newDerogationTitleLabel: 'Waiver subject',
      newDerogationClauseLabel: 'Policy clause',
      newDerogationRequesterLabel: 'Requesting team',
      newDerogationJustificationLabel: 'Operational justification',
      newDerogationCompensatingLabel: 'Compensating controls',
      newDerogationExpiryLabel: 'Expiration date',
    },
  },
  de: {
    pageTitle: 'Sicherheitsrichtlinien-Governance, Stufe-1-Kontrollen, Betrieb, Audits & Architektur',
    pageSubtitle:
      'Zentrale Steuerung der Umsetzung von Sicherheitsrichtlinien, Ausnahmegenehmigungen, Infrastrukturbetrieb, Audit-Maßnahmen, Sicherheitsstandards, Technologiebeobachtung und Teamleitung.',
    exportJsonBtn: 'JSON-Dossier exportieren',
    exportJsonSuccess: 'Dossier exportiert',
    resetDemoBtn: 'Status zurücksetzen',
    kpiPolicyCompliance: 'Richtlinienumsetzung',
    kpiL1Controls: 'Stufe-1-Kontrollen konform',
    kpiPendingDerogations: 'Offene Ausnahmen',
    kpiMcoAvailability: 'Betriebsverfügbarkeit',
    kpiAuditRemediation: 'Audit-Punkte geschlossen',
    kpiGuidesPublished: 'Veröffentlichte Standards',
    tabs: {
      policy_controls: 'Richtlinie & Stufe-1-Kontrollen',
      derogations: 'Ausnahmegenehmigungen',
      mco_audits: 'Infrastrukturbetrieb & Audits',
      guides_advisory: 'Standards, Beratung, Innovation & Beob.',
      arch_teams_tools: 'Architektur, Teamleitung & Werkzeuge',
    },
    sections: {
      policyApplicationTitle: 'Umsetzung der Sicherheitsrichtlinie',
      policyApplicationDesc:
        'Operative Durchsetzung der Sicherheitsanforderungen über Perimeter, Identitäten, Cloud und Rechenzentrum hinweg.',
      l1ControlsTitle: 'Periodische Stufe-1-Kontrollen',
      l1ControlsDesc:
        'Durchführung und Nachweis wiederkehrender wöchentlicher, monatlicher und quartalsweiser Konformitätsprüfungen.',
      derogationsTitle: 'Prüfung und Freigabe von Richtlinienausnahmen',
      derogationsDesc:
        'Bewertung von Abweichungen von der Sicherheitsrichtlinie, Validierung kompensierender Maßnahmen und Fristüberwachung.',
      newDerogationTitle: 'Neue Ausnahmegenehmigung erfassen',
      mcoTitle: 'Sicherstellung des laufenden Betriebs der Sicherheitsinfrastruktur',
      mcoDesc:
        'Überwachung, Bearbeitung und Lösung von Störungen und Problemen sowie Installation und Konfiguration.',
      auditsTitle: 'Teilnahme an internen/externen Audits & Konformitätsmaßnahmen',
      auditsDesc:
        'Begleitung von Audits, Umsetzung von Audit-Empfehlungen und Nachverfolgung von Korrekturmaßnahmen.',
      guidesTitle: 'Erstellung von Sicherheitsleitfäden und Standards',
      guidesDesc:
        'Härtungsrichtlinien, technische Standards und Betriebsleitfäden für Integrations- und Betriebsteams.',
      referentInnovationTitle: 'Fachliche Referenz & Innovative Lösungen',
      referentInnovationDesc:
        'Empfehlung von Sicherheitslösungen zur gleichzeitigen Verbesserung von Sicherheit, Qualität, Leistung und Betriebskosten.',
      techWatchTitle: 'Technologiebeobachtung & Empfehlungen',
      techWatchDesc:
        'Laufende Bewertung neuer Sicherheitstechnologien und strukturierte Einführungsempfehlungen.',
      architectureTitle: 'Definition und Umsetzung technischer Architekturen',
      architectureDesc:
        'HLD/LLD-Design, Implementierungsfreigabe und Aufbau hochverfügbarer Netzwerk- und Sicherheitsarchitekturen.',
      teamLeadershipTitle: 'Steuerung technischer Teams',
      teamLeadershipDesc:
        'Koordination von Engineering-, Betriebs- und Compliance-Teams hinsichtlich Lieferzielen und SLA-Vorgaben.',
      toolsEnvTitle: 'Werkzeuge & Betriebsumgebung',
      toolsEnvDesc:
        'Übersicht der eingesetzten Plattformen, Verantwortungsbereiche und Kompetenzstufen.',
    },
    filters: {
      all: 'Alle',
      weekly: 'Wöchentlich',
      monthly: 'Monatlich',
      quarterly: 'Quartalsweise',
      internal: 'Internes Audit',
      external: 'Externes Audit',
      firewall: 'Firewall',
      loadBalancing: 'Lastverteilung',
      datacenterLan: 'Rechenzentrums-LAN',
      governanceOps: 'Governance & Betrieb',
      searchPlaceholder: 'Kontrolle, Standard oder Werkzeug suchen…',
    },
    statuses: {
      enforced: 'Durchgesetzt',
      reviewNeeded: 'Prüfung erforderlich',
      compliant: 'Konform',
      deviation: 'Abweichung erkannt',
      scheduled: 'Geplant',
      pending: 'In Prüfung',
      approved_conditions: 'Mit Auflagen genehmigt',
      rejected: 'Abgelehnt',
      revoked: 'Widerrufen',
      open: 'Offen',
      in_progress: 'In Bearbeitung',
      resolved: 'Gelöst',
      in_remediation: 'In Behebung',
      verified_closed: 'Verifiziert geschlossen',
      adopt: 'Einführen',
      pilot: 'Pilotieren',
      monitor: 'Beobachten',
      published: 'Veröffentlicht',
      draft: 'Entwurf',
      endorsed: 'Empfohlen',
      proposed: 'In Bewertung',
      expert: 'Expertenniveau',
      practitioner: 'Praxiserprobt',
      foundation: 'Grundlagenpraxis',
      critical: 'Kritisch',
      high: 'Hoch',
      medium: 'Mittel',
      monitoring: 'Überwachung',
      incident_problem: 'Störung / Problem',
      install_config: 'Installation & Konfiguration',
    },
    actions: {
      verifyPolicy: 'Prüfung umschalten',
      markCompliant: 'Als konform markieren',
      flagDeviation: 'Abweichung melden',
      approveWithConditions: 'Mit Auflagen freigeben',
      rejectDerogation: 'Ablehnen',
      revokeDerogation: 'Widerrufen',
      addDerogation: 'Neue Ausnahme',
      submitDerogation: 'Antrag speichern',
      cancel: 'Abbrechen',
      advanceTicket: 'Status weiterführen',
      advanceRemediation: 'Fortschritt erhöhen',
      copyStandard: 'Standard kopieren',
      copied: 'Kopiert',
      toggleEndorse: 'Empfehlen',
      cycleAdoption: 'Bewertung ändern',
      advanceStage: 'Nächste Phase',
      completeMilestone: 'Ergebnis abschließen',
      openModule: 'Verknüpftes Modul öffnen',
    },
    labels: {
      framework: 'Rahmenwerk',
      lastVerified: 'Zuletzt geprüft',
      owner: 'Verantwortlich',
      frequency: 'Turnus',
      evidence: 'Prüfnachweis',
      policyClause: 'Betroffene Richtlinienklausel',
      requester: 'Antragsteller',
      justification: 'Fachliche Begründung',
      compensatingControls: 'Erforderliche Ausgleichsmaßnahmen',
      expiryDate: 'Ablaufdatum',
      riskLevel: 'Risiko',
      uptime: 'Verfügbarkeit',
      sla: 'SLA-Ziel',
      dueDate: 'Zieldatum',
      progress: 'Fortschritt',
      securityGain: 'Sicherheitsgewinn',
      qualityGain: 'Qualitätsgewinn',
      performanceGain: 'Leistung',
      opexImpact: 'Betriebskosten',
      referentScope: 'Referenzrolle',
      deliverable: 'Kernlieferobjekt',
      members: 'Ingenieure',
      sprintProgress: 'Abgeschlossene Lieferobjekte',
      slaHealth: 'SLA-Einhaltung',
      proficiency: 'Kompetenzstufe',
      environment: 'Einsatzbereich',
      noMatches: 'Keine Einträge entsprechen den aktiven Filtern.',
      resetFilters: 'Filter zurücksetzen',
      newDerogationTitleLabel: 'Gegenstand der Ausnahme',
      newDerogationClauseLabel: 'Richtlinienklausel',
      newDerogationRequesterLabel: 'Antragstellendes Team',
      newDerogationJustificationLabel: 'Betriebliche Begründung',
      newDerogationCompensatingLabel: 'Ausgleichsmaßnahmen',
      newDerogationExpiryLabel: 'Ablaufdatum',
    },
  },
  es: {
    pageTitle: 'Gobierno de Política de Seguridad, Controles Nivel 1, MCO, Auditorías y Arquitectura',
    pageSubtitle:
      'Centro unificado para la aplicación de la política de seguridad, instrucción de excepciones, mantenimiento operativo de infraestructuras, auditorías, guías y estándares, vigilancia tecnológica y dirección de equipos técnicos.',
    exportJsonBtn: 'Exportar dossier JSON',
    exportJsonSuccess: 'Dossier exportado',
    resetDemoBtn: 'Restablecer estado',
    kpiPolicyCompliance: 'Aplicación de política',
    kpiL1Controls: 'Controles Nivel 1 conformes',
    kpiPendingDerogations: 'Excepciones pendientes',
    kpiMcoAvailability: 'Disponibilidad MCO',
    kpiAuditRemediation: 'Recomendaciones cerradas',
    kpiGuidesPublished: 'Estándares publicados',
    tabs: {
      policy_controls: 'Política y Controles Nivel 1',
      derogations: 'Excepciones de Política',
      mco_audits: 'MCO Infraestructuras y Auditorías',
      guides_advisory: 'Guías, Referente, Innovación y Vigilancia',
      arch_teams_tools: 'Arquitectura, Equipos y Herramientas',
    },
    sections: {
      policyApplicationTitle: 'Aplicación de la Política de Seguridad',
      policyApplicationDesc:
        'Ejecución operativa de los requisitos de seguridad en perímetro, identidad, nube y centro de datos.',
      l1ControlsTitle: 'Controles periódicos de Nivel 1',
      l1ControlsDesc:
        'Ejecución y trazabilidad de comprobaciones periódicas semanales, mensuales y trimestrales de cumplimiento.',
      derogationsTitle: 'Validación e instrucción de excepciones de seguridad',
      derogationsDesc:
        'Análisis de solicitudes que contravienen la política de seguridad, validación de controles compensatorios y vencimientos.',
      newDerogationTitle: 'Instruir nueva solicitud de excepción',
      mcoTitle: 'Mantenimiento en condiciones operativas (MCO) de infraestructuras de seguridad',
      mcoDesc:
        'Supervisión continua, gestión y resolución de incidentes y problemas, e instalación y configuración.',
      auditsTitle: 'Participación en auditorías (internas / externas) y remediación',
      auditsDesc:
        'Seguimiento de hallazgos de auditorías internas y externas, aplicación de recomendaciones y restauración de conformidad.',
      guidesTitle: 'Redacción de guías y estándares de seguridad',
      guidesDesc:
        'Líneas base de endurecimiento, estándares técnicos y guías operativas para equipos de despliegue y operación.',
      referentInnovationTitle: 'Referente de Implementación y Soluciones Innovadoras',
      referentInnovationDesc:
        'Propuesta y prescripción de soluciones para mejorar conjuntamente seguridad, calidad, rendimiento y costes operativos.',
      techWatchTitle: 'Vigilancia tecnológica y prescripción',
      techWatchDesc:
        'Evaluación continua de tecnologías emergentes y criterios claros de adopción.',
      architectureTitle: 'Definición e implementación de arquitecturas técnicas',
      architectureDesc:
        'Diseño HLD/LLD, validación técnica y despliegue de arquitecturas de red y seguridad resilientes.',
      teamLeadershipTitle: 'Dirección de equipos técnicos',
      teamLeadershipDesc:
        'Coordinación de equipos de ingeniería, operación MCO y cumplimiento sobre entregables y acuerdos de nivel de servicio.',
      toolsEnvTitle: 'Herramientas y Entorno operativo',
      toolsEnvDesc:
        'Inventario de plataformas dominadas, alcance operativo y nivel de especialización por dominio.',
    },
    filters: {
      all: 'Todos',
      weekly: 'Semanal',
      monthly: 'Mensual',
      quarterly: 'Trimestral',
      internal: 'Auditoría interna',
      external: 'Auditoría externa',
      firewall: 'Cortafuegos',
      loadBalancing: 'Balanceo de carga',
      datacenterLan: 'LAN Centro de Datos',
      governanceOps: 'Gobierno y Operación',
      searchPlaceholder: 'Buscar control, estándar o herramienta…',
    },
    statuses: {
      enforced: 'Aplicada',
      reviewNeeded: 'Revisión requerida',
      compliant: 'Conforme',
      deviation: 'Desviación detectada',
      scheduled: 'Programado',
      pending: 'En instrucción',
      approved_conditions: 'Aprobada con condiciones',
      rejected: 'Rechazada',
      revoked: 'Revocada',
      open: 'Abierto',
      in_progress: 'En curso',
      resolved: 'Resuelto',
      in_remediation: 'En remediación',
      verified_closed: 'Cerrada y verificada',
      adopt: 'Adoptar',
      pilot: 'Pilotar',
      monitor: 'Vigilar',
      published: 'Publicado',
      draft: 'Borrador',
      endorsed: 'Prescrita',
      proposed: 'En evaluación',
      expert: 'Nivel experto',
      practitioner: 'Práctica consolidada',
      foundation: 'Nociones operativas',
      critical: 'Crítico',
      high: 'Alto',
      medium: 'Medio',
      monitoring: 'Supervisión',
      incident_problem: 'Incidente / Problema',
      install_config: 'Instalación y Configuración',
    },
    actions: {
      verifyPolicy: 'Alternar verificación',
      markCompliant: 'Marcar conforme',
      flagDeviation: 'Reportar desviación',
      approveWithConditions: 'Aprobar con condiciones',
      rejectDerogation: 'Rechazar',
      revokeDerogation: 'Revocar',
      addDerogation: 'Nueva excepción',
      submitDerogation: 'Registrar solicitud',
      cancel: 'Cancelar',
      advanceTicket: 'Avanzar estado',
      advanceRemediation: 'Avanzar remediación',
      copyStandard: 'Copiar estándar',
      copied: 'Copiado',
      toggleEndorse: 'Prescribir',
      cycleAdoption: 'Cambiar postura',
      advanceStage: 'Siguiente fase',
      completeMilestone: 'Completar entregable',
      openModule: 'Abrir módulo vinculado',
    },
    labels: {
      framework: 'Marco',
      lastVerified: 'Última verificación',
      owner: 'Responsable',
      frequency: 'Periodicidad',
      evidence: 'Evidencia de control',
      policyClause: 'Cláusula afectada',
      requester: 'Solicitante',
      justification: 'Justificación operativa',
      compensatingControls: 'Controles compensatorios exigidos',
      expiryDate: 'Vencimiento',
      riskLevel: 'Riesgo',
      uptime: 'Disponibilidad',
      sla: 'Objetivo SLA',
      dueDate: 'Fecha objetivo',
      progress: 'Progreso',
      securityGain: 'Mejora de seguridad',
      qualityGain: 'Mejora de calidad',
      performanceGain: 'Rendimiento',
      opexImpact: 'Costes operativos',
      referentScope: 'Rol de referente',
      deliverable: 'Entregable clave',
      members: 'Ingenieros',
      sprintProgress: 'Entregables completados',
      slaHealth: 'Cumplimiento SLA',
      proficiency: 'Nivel',
      environment: 'Alcance operativo',
      noMatches: 'No hay elementos que coincidan con los filtros.',
      resetFilters: 'Restablecer filtros',
      newDerogationTitleLabel: 'Asunto de la excepción',
      newDerogationClauseLabel: 'Cláusula de política',
      newDerogationRequesterLabel: 'Equipo solicitante',
      newDerogationJustificationLabel: 'Justificación operativa',
      newDerogationCompensatingLabel: 'Controles compensatorios',
      newDerogationExpiryLabel: 'Fecha de vencimiento',
    },
  },
  ja: {
    pageTitle: 'セキュリティポリシー統制・レベル1定期点検・保守運用・監査・技術アーキテクチャ',
    pageSubtitle:
      'セキュリティポリシーの適用、レベル1定期統制、例外申請審査、インフラ保守運用、内外監査対応、ガイド・標準策定、技術動向調査、技術チーム統括を一元管理します。',
    exportJsonBtn: 'JSONレポート出力',
    exportJsonSuccess: '出力完了',
    resetDemoBtn: '初期状態に戻す',
    kpiPolicyCompliance: 'ポリシー適用率',
    kpiL1Controls: 'レベル1点検適合',
    kpiPendingDerogations: '審査中の例外申請',
    kpiMcoAvailability: 'セキュリティ基盤稼働率',
    kpiAuditRemediation: '監査是正完了',
    kpiGuidesPublished: '公開済み標準ガイド',
    tabs: {
      policy_controls: 'ポリシー・レベル1点検',
      derogations: '例外申請の審査',
      mco_audits: '基盤保守運用・監査',
      guides_advisory: '標準・助言・革新・技術調査',
      arch_teams_tools: '設計・チーム統括・ツール',
    },
    sections: {
      policyApplicationTitle: 'セキュリティポリシーの適用',
      policyApplicationDesc:
        '境界防御、認証・特権管理、暗号、クラウド、データセンター全体へのセキュリティ要件適用を管理します。',
      l1ControlsTitle: 'レベル1定期統制チェック',
      l1ControlsDesc:
        '週次・月次・四半期ごとのレベル1定期点検の実施状況と証跡を追跡します。',
      derogationsTitle: 'ポリシー例外申請の審査と承認',
      derogationsDesc:
        'セキュリティポリシーに対する例外申請の妥当性審査、補完統制の検証、有効期限管理を行います。',
      newDerogationTitle: '新規例外申請を起票',
      mcoTitle: 'セキュリティ基盤の継続運用・保守',
      mcoDesc:
        '常時監視、インシデント・問題対応と解決、機器の導入・構成管理を統括します。',
      auditsTitle: '内部・外部監査への対応および是正管理',
      auditsDesc:
        '内部・外部監査の指摘事項、推奨事項の実装、および適合性回復の進捗を管理します。',
      guidesTitle: 'セキュリティガイドおよび標準の策定',
      guidesDesc:
        '運用・構築チーム向けにハードニング基準、設計標準、運用手順書を整備・公開します。',
      referentInnovationTitle: '実装リファレントおよび革新的改善提案',
      referentInnovationDesc:
        'セキュリティ・品質・性能・運用コストを同時に改善するソリューションの提案と推奨を管理します。',
      techWatchTitle: '技術動向調査とソリューション提言',
      techWatchDesc:
        '最新セキュリティ技術の継続評価と導入方針（採用・試験導入・継続監視）を策定します。',
      architectureTitle: '技術アーキテクチャの定義と実装',
      architectureDesc:
        '基本設計・詳細設計から構築・運用移行までの高可用セキュリティ基盤設計を管理します。',
      teamLeadershipTitle: '技術チームの統括と推進',
      teamLeadershipDesc:
        'エンジニアリング、保守運用、監査対応チームのマイルストーンとSLA達成状況を管理します。',
      toolsEnvTitle: 'ツールおよび運用環境',
      toolsEnvDesc:
        '主要セキュリティ・ネットワーク基盤の熟練度と運用範囲を一覧化します。',
    },
    filters: {
      all: 'すべて',
      weekly: '週次',
      monthly: '月次',
      quarterly: '四半期',
      internal: '内部監査',
      external: '外部監査',
      firewall: 'ファイアウォール',
      loadBalancing: '負荷分散',
      datacenterLan: 'データセンターLAN',
      governanceOps: 'ガバナンス・運用',
      searchPlaceholder: '点検項目・標準・ツールを検索…',
    },
    statuses: {
      enforced: '適用済み',
      reviewNeeded: '要見直し',
      compliant: '適合',
      deviation: '逸脱検出',
      scheduled: '実施予定',
      pending: '審査中',
      approved_conditions: '条件付き承認',
      rejected: '却下',
      revoked: '取消済み',
      open: '未着手',
      in_progress: '対応中',
      resolved: '解決済み',
      in_remediation: '是正中',
      verified_closed: '検証完了',
      adopt: '採用',
      pilot: '試験導入',
      monitor: '継続監視',
      published: '公開済み',
      draft: '草案',
      endorsed: '推奨済み',
      proposed: '評価中',
      expert: 'エキスパート',
      practitioner: '実務習熟',
      foundation: '基礎知識',
      critical: '重大',
      high: '高',
      medium: '中',
      monitoring: '監視',
      incident_problem: '障害・問題対応',
      install_config: '導入・構成',
    },
    actions: {
      verifyPolicy: '検証状態を切替',
      markCompliant: '適合にする',
      flagDeviation: '逸脱を記録',
      approveWithConditions: '条件付き承認',
      rejectDerogation: '却下',
      revokeDerogation: '取消',
      addDerogation: '例外を起票',
      submitDerogation: '申請を登録',
      cancel: 'キャンセル',
      advanceTicket: '状態を進める',
      advanceRemediation: '是正を進める',
      copyStandard: '標準をコピー',
      copied: 'コピー済み',
      toggleEndorse: '推奨切替',
      cycleAdoption: '方針を切替',
      advanceStage: '次フェーズへ',
      completeMilestone: '成果物を完了',
      openModule: '関連モジュールを開く',
    },
    labels: {
      framework: '準拠枠組み',
      lastVerified: '最終確認日',
      owner: '担当',
      frequency: '周期',
      evidence: '点検証跡',
      policyClause: '対象ポリシー条項',
      requester: '申請元',
      justification: '業務上の理由',
      compensatingControls: '必須の補完統制',
      expiryDate: '有効期限',
      riskLevel: 'リスク',
      uptime: '稼働率',
      sla: 'SLA目標',
      dueDate: '完了期限',
      progress: '進捗',
      securityGain: 'セキュリティ向上',
      qualityGain: '品質向上',
      performanceGain: '性能改善',
      opexImpact: '運用コスト効果',
      referentScope: 'リファレント役割',
      deliverable: '主要成果物',
      members: '担当人数',
      sprintProgress: '完了成果物',
      slaHealth: 'SLA遵守率',
      proficiency: '習熟度',
      environment: '運用範囲',
      noMatches: '条件に一致する項目はありません。',
      resetFilters: 'フィルタをリセット',
      newDerogationTitleLabel: '例外申請の件名',
      newDerogationClauseLabel: '対象条項',
      newDerogationRequesterLabel: '申請チーム',
      newDerogationJustificationLabel: '運用上の理由',
      newDerogationCompensatingLabel: '補完統制策',
      newDerogationExpiryLabel: '有効期限',
    },
  },
};

export const INITIAL_POLICY_DOMAINS: SecurityPolicyDomainItem[] = [
  {
    id: 'POL-01',
    code: 'PSSI-NET-01',
    title: {
      fr: 'Filtrage périmétrique multi-constructeurs & cloisonnement DMZ',
      en: 'Multi-Vendor Perimeter Filtering & DMZ Segmentation',
      de: 'Herstellerübergreifende Perimeterfilterung & DMZ-Segmentierung',
      es: 'Filtrado perimetral multifabricante y segmentación DMZ',
      ja: 'マルチベンダー境界フィルタリングおよびDMZ分離',
    },
    scope: {
      fr: 'Palo Alto, Fortinet, Check Point, OpenBSD PF et répartiteurs F5',
      en: 'Palo Alto, Fortinet, Check Point, OpenBSD PF, and F5 load balancers',
      de: 'Palo Alto, Fortinet, Check Point, OpenBSD PF und F5-Load-Balancer',
      es: 'Palo Alto, Fortinet, Check Point, OpenBSD PF y balanceadores F5',
      ja: 'Palo Alto・Fortinet・Check Point・OpenBSD PF・F5負荷分散装置',
    },
    frameworkRef: 'ISO 27001 A.8.20 · NIST CSF PR.IR · ANSSI PSSI',
    enforced: true,
    compliancePct: 98,
    lastVerified: '2026-12-15',
  },
  {
    id: 'POL-02',
    code: 'PSSI-IAM-02',
    title: {
      fr: 'Contrôle d’accès privilégié (PAM), MFA fort & bastions d’administration',
      en: 'Privileged Access Management (PAM), Strong MFA & Admin Bastions',
      de: 'Privilegierte Zugriffsverwaltung (PAM), starke MFA & Admin-Bastions',
      es: 'Gestión de accesos privilegiados (PAM), MFA robusta y bastiones',
      ja: '特権アクセス管理（PAM）・強固なMFA・管理バスティオン',
    },
    scope: {
      fr: 'Comptes d’administration réseau, hyperviseurs et consoles SIEM',
      en: 'Network admin accounts, hypervisors, and SIEM management consoles',
      de: 'Netzwerk-Admin-Konten, Hypervisoren und SIEM-Konsolen',
      es: 'Cuentas administrativas de red, hipervisores y consolas SIEM',
      ja: 'ネットワーク管理者アカウント・ハイパーバイザ・SIEM管理コンソール',
    },
    frameworkRef: 'ISO 27001 A.8.2 · NIST SP 800-53 AC-6 · NIS2',
    enforced: true,
    compliancePct: 95,
    lastVerified: '2026-12-14',
  },
  {
    id: 'POL-03',
    code: 'PSSI-LAN-03',
    title: {
      fr: 'Sécurisation du cœur LAN Datacenter, routage OSPF/BGP et VXLAN/EVPN',
      en: 'Datacenter LAN Core Hardening, OSPF/BGP Routing & VXLAN/EVPN',
      de: 'Härtung des Rechenzentrums-LANs, OSPF/BGP-Routing & VXLAN/EVPN',
      es: 'Endurecimiento LAN de centro de datos, enrutamiento OSPF/BGP y VXLAN/EVPN',
      ja: 'データセンターLANコア強化・OSPF/BGPルーティング・VXLAN/EVPN',
    },
    scope: {
      fr: 'Commutateurs Cisco/Arista, authentification MD5/TCP-AO et isolation VRF',
      en: 'Cisco/Arista switches, routing authentication, and VRF tenant isolation',
      de: 'Cisco/Arista-Switches, Routing-Authentifizierung und VRF-Mandantentrennung',
      es: 'Switches Cisco/Arista, autenticación de rutas y aislamiento VRF',
      ja: 'Cisco/Aristaスイッチ・ルーティング認証・VRFテナント分離',
    },
    frameworkRef: 'NIST SP 800-53 SC-7 · EBIOS-RM · CIS Network',
    enforced: true,
    compliancePct: 94,
    lastVerified: '2026-12-12',
  },
  {
    id: 'POL-04',
    code: 'PSSI-CRY-04',
    title: {
      fr: 'Standards cryptographiques TLS 1.3, gestion PKI & trajectoire post-quantique',
      en: 'TLS 1.3 Cryptographic Standards, PKI Lifecycle & Post-Quantum Path',
      de: 'TLS-1.3-Kryptografiestandards, PKI-Lebenszyklus & Post-Quanten-Pfad',
      es: 'Estándares criptográficos TLS 1.3, ciclo de vida PKI y ruta poscuántica',
      ja: 'TLS 1.3暗号標準・PKIライフサイクル・耐量子移行方針',
    },
    scope: {
      fr: 'Terminaisons SSL/TLS F5, tunnels VPN IPsec/WireGuard et certificats internes',
      en: 'F5 SSL/TLS termination, IPsec/WireGuard VPNs, and internal certificates',
      de: 'F5-SSL/TLS-Terminierung, IPsec/WireGuard-VPNs und interne Zertifikate',
      es: 'Terminación SSL/TLS en F5, túneles VPN IPsec/WireGuard y certificados',
      ja: 'F5 SSL/TLS終端・IPsec/WireGuard VPN・内部証明書基盤',
    },
    frameworkRef: 'ANSSI RGS · NIST FIPS 203 · DORA Art. 9',
    enforced: false,
    compliancePct: 88,
    lastVerified: '2026-12-10',
  },
];

export const INITIAL_L1_CONTROLS: Level1ControlItem[] = [
  {
    id: 'CTL-L1-01',
    code: 'CTRL-L1-FW-01',
    title: {
      fr: 'Revue périodique des règles pare-feu « Any » et règles orphelines',
      en: 'Periodic Review of Permissive Firewall Rules & Shadowed Entries',
      de: 'Periodische Prüfung permissiver Firewall-Regeln & verwaister Einträge',
      es: 'Revisión periódica de reglas de cortafuegos permisivas y huérfanas',
      ja: '過剰許可ファイアウォールルールおよび重複ルールの定期点検',
    },
    description: {
      fr: 'Contrôle de niveau 1 sur les politiques Palo Alto, Fortinet et Check Point pour détecter tout flux non justifié.',
      en: 'Level-1 check across Palo Alto, Fortinet, and Check Point policies to detect unapproved broad flows.',
      de: 'Stufe-1-Prüfung auf Palo Alto, Fortinet und Check Point zur Erkennung ungenehmigter Regeln.',
      es: 'Control de nivel 1 en políticas Palo Alto, Fortinet y Check Point para detectar flujos sin justificación.',
      ja: 'Palo Alto・Fortinet・Check Point上の未承認広域通信を検出するレベル1点検。',
    },
    frequency: 'weekly',
    owner: {
      fr: 'Équipe Sécurité Périmétrique',
      en: 'Perimeter Security Team',
      de: 'Perimeter-Sicherheitsteam',
      es: 'Equipo de Seguridad Perimetral',
      ja: '境界セキュリティチーム',
    },
    status: 'compliant',
    lastRunDate: '2026-12-15',
    evidenceSummary: {
      fr: '0 règle critique non tracée sur 1 420 règles auditées ; export horodaté archivé.',
      en: '0 untracked critical rules across 1,420 inspected entries; timestamped export archived.',
      de: '0 nicht nachvollziehbare kritische Regeln bei 1.420 geprüften Einträgen; Export archiviert.',
      es: '0 reglas críticas sin trazabilidad sobre 1.420 reglas revisadas; informe archivado.',
      ja: '1,420件のルール中、未承認の重大ルール0件。タイムスタンプ付き証跡を保管済み。',
    },
  },
  {
    id: 'CTL-L1-02',
    code: 'CTRL-L1-PAM-02',
    title: {
      fr: 'Contrôle des comptes d’administration et sessions bastion hors plage',
      en: 'Admin Account Hygiene & Out-of-Hours Bastion Session Check',
      de: 'Prüfung von Admin-Konten & Bastion-Sitzungen außerhalb der Betriebszeit',
      es: 'Control de cuentas administrativas y sesiones en bastión fuera de horario',
      ja: '特権アカウント棚卸しおよび時間外バスティオン接続点検',
    },
    description: {
      fr: 'Vérification mensuelle des comptes privilégiés actifs, rotation des secrets et corrélation des tickets de changement.',
      en: 'Monthly verification of active privileged accounts, credential rotation, and change-ticket correlation.',
      de: 'Monatliche Prüfung aktiver privilegierter Konten, Passwortrotation und Change-Ticket-Abgleich.',
      es: 'Verificación mensual de cuentas privilegiadas activas, rotación de secretos y tickets de cambio.',
      ja: '有効な特権アカウント、認証情報ローテーション、変更チケットとの突合を月次確認。',
    },
    frequency: 'monthly',
    owner: {
      fr: 'Référent IAM / PAM',
      en: 'IAM / PAM Lead',
      de: 'IAM-/PAM-Verantwortlicher',
      es: 'Referente IAM / PAM',
      ja: 'IAM・PAM責任者',
    },
    status: 'compliant',
    lastRunDate: '2026-12-11',
    evidenceSummary: {
      fr: '100 % des connexions privilégiées corrélées à un ticket validé.',
      en: '100% of privileged sessions correlated with approved change tickets.',
      de: '100 % der privilegierten Sitzungen mit genehmigten Change-Tickets abgeglichen.',
      es: '100 % de las sesiones privilegiadas correlacionadas con un ticket aprobado.',
      ja: '特権接続の100%が承認済み変更チケットと紐付け確認済み。',
    },
  },
  {
    id: 'CTL-L1-03',
    code: 'CTRL-L1-TLS-03',
    title: {
      fr: 'Vérification des profils TLS et échéances certificats F5 BIG-IP',
      en: 'F5 BIG-IP TLS Cipher Profile & Certificate Expiry Verification',
      de: 'Prüfung der F5-BIG-IP-TLS-Profile & Zertifikatslaufzeiten',
      es: 'Verificación de perfiles TLS y caducidad de certificados en F5 BIG-IP',
      ja: 'F5 BIG-IP TLS暗号プロファイルおよび証明書有効期限点検',
    },
    description: {
      fr: 'Contrôle mensuel des VIP publiés sur F5 afin d’éliminer TLS 1.0/1.1 et anticiper les renouvellements à 30 jours.',
      en: 'Monthly inspection of published F5 VIPs to eliminate legacy TLS 1.0/1.1 and track 30-day renewals.',
      de: 'Monatliche Kontrolle veröffentlichter F5-VIPs zur Abschaltung von TLS 1.0/1.1 und 30-Tage-Erneuerungen.',
      es: 'Inspección mensual de VIPs publicados en F5 para retirar TLS 1.0/1.1 y renovar certificados a 30 días.',
      ja: '公開VIP上の旧TLS 1.0/1.1排除および30日以内期限切れ証明書の月次点検。',
    },
    frequency: 'monthly',
    owner: {
      fr: 'Spécialiste Répartition F5',
      en: 'F5 Load Balancing Specialist',
      de: 'F5-Load-Balancing-Spezialist',
      es: 'Especialista en Balanceo F5',
      ja: 'F5負荷分散担当',
    },
    status: 'deviation',
    lastRunDate: '2026-12-13',
    evidenceSummary: {
      fr: '2 VIP partenaires encore en TLS 1.2 sans PFS strict — dérogation DER-2026-014 en cours d’instruction.',
      en: '2 partner VIPs still running legacy TLS 1.2 ciphers — waiver DER-2026-014 currently under review.',
      de: '2 Partner-VIPs nutzen noch ältere TLS-1.2-Cipher — Ausnahme DER-2026-014 in Prüfung.',
      es: '2 VIPs de socios aún con cifrado TLS 1.2 heredado — excepción DER-2026-014 en instrucción.',
      ja: '外部連携VIP 2件で旧TLS 1.2暗号を継続使用中。例外申請DER-2026-014を審査中。',
    },
  },
  {
    id: 'CTL-L1-04',
    code: 'CTRL-L1-DC-04',
    title: {
      fr: 'Audit trimestriel de cohérence routage OSPF/BGP & isolation VXLAN/EVPN',
      en: 'Quarterly OSPF/BGP Routing Hygiene & VXLAN/EVPN Isolation Check',
      de: 'Quartalsprüfung der OSPF/BGP-Routing-Konsistenz & VXLAN/EVPN-Trennung',
      es: 'Control trimestral de coherencia OSPF/BGP y aislamiento VXLAN/EVPN',
      ja: 'OSPF/BGPルーティング整合性およびVXLAN/EVPN分離の四半期点検',
    },
    description: {
      fr: 'Validation des filtres de préfixes BGP, authentification des voisinages OSPF et séparation des VNI sur Cisco et Arista.',
      en: 'Verification of BGP prefix filters, OSPF neighbor authentication, and VNI separation across Cisco and Arista.',
      de: 'Prüfung von BGP-Präfixfiltern, OSPF-Nachbarauthentifizierung und VNI-Trennung auf Cisco und Arista.',
      es: 'Verificación de filtros de prefijos BGP, autenticación OSPF y separación de VNI en Cisco y Arista.',
      ja: 'Cisco・Arista機器のBGPプレフィックス制御、OSPF認証、VNI分離を四半期確認。',
    },
    frequency: 'quarterly',
    owner: {
      fr: 'Architecte LAN Datacenter',
      en: 'Datacenter LAN Architect',
      de: 'Rechenzentrums-LAN-Architekt',
      es: 'Arquitecto LAN Centro de Datos',
      ja: 'データセンターLANアーキテクト',
    },
    status: 'scheduled',
    lastRunDate: '2026-10-02',
    evidenceSummary: {
      fr: 'Prochaine fenêtre planifiée le 2026-12-22 avec capture automatisée des tables de routage.',
      en: 'Next verification window scheduled for 2026-12-22 with automated routing table snapshots.',
      de: 'Nächstes Prüffenster geplant am 2026-12-22 mit automatisierten Routing-Tabellen-Snapshots.',
      es: 'Próxima ventana programada el 2026-12-22 con captura automática de tablas de enrutamiento.',
      ja: '次回点検は2026-12-22に予定。ルーティングテーブル自動取得を実施予定。',
    },
  },
];

export const INITIAL_DEROGATIONS: PolicyDerogationItem[] = [
  {
    id: 'DER-01',
    reference: 'DER-2026-014',
    title: {
      fr: 'Maintien temporaire TLS 1.2 sur passerelle B2B partenaire bancaire',
      en: 'Temporary TLS 1.2 Retention on Banking Partner B2B Gateway',
      de: 'Befristeter Weiterbetrieb von TLS 1.2 am B2B-Bankpartner-Gateway',
      es: 'Mantenimiento temporal de TLS 1.2 en pasarela B2B de socio bancario',
      ja: '金融パートナー連携B2BゲートウェイにおけるTLS 1.2一時継続',
    },
    policyClause: 'PSSI-CRY-04 §3.2',
    requester: {
      fr: 'Direction des Flux Paiements',
      en: 'Payments Integration Division',
      de: 'Bereich Zahlungsverkehr',
      es: 'Dirección de Flujos de Pagos',
      ja: '決済連携システム部門',
    },
    businessJustification: {
      fr: 'Migration du middleware partenaire reportée de 45 jours ; coupure immédiate bloquante pour les règlements SEPA.',
      en: 'Partner middleware upgrade delayed by 45 days; immediate cutoff would halt SEPA settlement flows.',
      de: 'Partner-Middleware-Upgrade um 45 Tage verschoben; sofortige Abschaltung blockiert SEPA-Abwicklung.',
      es: 'Actualización del middleware del socio retrasada 45 días; el corte inmediato detendría liquidaciones SEPA.',
      ja: '連携先ミドルウェア改修が45日遅延。即時遮断すると決済処理が停止するため。',
    },
    compensatingControls: {
      fr: 'Filtrage IP source strict sur pare-feu Palo Alto, authentification mTLS client et alertes SIEM dédiées.',
      en: 'Strict source-IP allowlisting on Palo Alto firewall, client mTLS enforcement, and dedicated SIEM alerts.',
      de: 'Strikte Quell-IP-Freigabe auf Palo-Alto-Firewall, Client-mTLS und dedizierte SIEM-Alarmierung.',
      es: 'Lista blanca estricta de IP origen en Palo Alto, mTLS cliente obligatorio y alertas SIEM dedicadas.',
      ja: 'Palo Altoでの送信元IP厳格制限、クライアントmTLS強制、専用SIEM監視アラート設定。',
    },
    riskLevel: 'high',
    expiryDate: '2027-01-31',
    status: 'pending',
  },
  {
    id: 'DER-02',
    reference: 'DER-2026-011',
    title: {
      fr: 'Flux SNMPv2c en lecture seule sur sonde énergie salle serveur legacy',
      en: 'Read-Only SNMPv2c Telemetry on Legacy Datacenter Power Sensor',
      de: 'Nur-Lese-SNMPv2c auf älterem Rechenzentrums-Stromsensor',
      es: 'Flujo SNMPv2c de solo lectura en sonda eléctrica heredada de sala',
      ja: '旧世代データセンター電力センサーの読み取り専用SNMPv2c許可',
    },
    policyClause: 'PSSI-NET-01 §5.4',
    requester: {
      fr: 'Exploitation Datacenter & Énergie',
      en: 'Datacenter Facilities & Power Ops',
      de: 'Rechenzentrumsbetrieb & Energie',
      es: 'Operación de Centro de Datos y Energía',
      ja: 'データセンター設備運用チーム',
    },
    businessJustification: {
      fr: 'Firmware sonde PDU incompatible SNMPv3 jusqu’au remplacement matériel prévu au T1.',
      en: 'Legacy PDU sensor firmware lacks SNMPv3 support until scheduled Q1 hardware refresh.',
      de: 'Ältere PDU-Firmware unterstützt kein SNMPv3 bis zum geplanten Hardware-Austausch im Q1.',
      es: 'El firmware de la sonda PDU no soporta SNMPv3 hasta la renovación de hardware del T1.',
      ja: '第1四半期の機器更改までPDUセンサーのファームウェアがSNMPv3非対応のため。',
    },
    compensatingControls: {
      fr: 'VLAN OOB isolé sans routage Internet, ACL dédiée vers unique collecteur et communauté restreinte.',
      en: 'Isolated OOB VLAN with zero Internet reachability, strict host ACL to single collector, read-only scope.',
      de: 'Isoliertes OOB-VLAN ohne Internetzugang, strikte Host-ACL zu einem Kollektor, nur lesend.',
      es: 'VLAN OOB aislada sin salida a Internet, ACL estricta hacia un único colector en solo lectura.',
      ja: '外部非接続の独立OOB VLANへ隔離し、単一監視コレクタのみへ厳格ACLを適用。',
    },
    riskLevel: 'medium',
    expiryDate: '2027-03-15',
    status: 'approved_conditions',
  },
  {
    id: 'DER-03',
    reference: 'DER-2026-015',
    title: {
      fr: 'Ouverture SSH directe depuis poste prestataire sans bastion PAM',
      en: 'Direct SSH Access from Vendor Workstation Bypassing PAM Bastion',
      de: 'Direkter SSH-Zugriff von Dienstleister-Arbeitsplatz ohne PAM-Bastion',
      es: 'Apertura SSH directa desde equipo de proveedor sin bastión PAM',
      ja: 'PAMバスティオンを経由しない外部委託端末からの直接SSH接続',
    },
    policyClause: 'PSSI-IAM-02 §2.1',
    requester: {
      fr: 'Projet Intégration Progiciel',
      en: 'ERP Integration Project Team',
      de: 'ERP-Integrationsprojekt',
      es: 'Proyecto de Integración ERP',
      ja: '業務パッケージ導入プロジェクト',
    },
    businessJustification: {
      fr: 'Demande de confort pour débogage rapide par un prestataire externe.',
      en: 'Requested for rapid troubleshooting convenience by an external contractor.',
      de: 'Angefragt zur schnelleren Fehlerbehebung durch einen externen Dienstleister.',
      es: 'Solicitado por comodidad para depuración rápida por proveedor externo.',
      ja: '外部ベンダーによる迅速な調査のための直接接続要望。',
    },
    compensatingControls: {
      fr: 'Insuffisant — refusé : utilisation obligatoire du bastion PAM avec enregistrement de session et MFA.',
      en: 'Insufficient — rejected: mandatory PAM bastion with session recording and MFA required.',
      de: 'Unzureichend — abgelehnt: PAM-Bastion mit Sitzungsaufzeichnung und MFA verpflichtend.',
      es: 'Insuficiente — rechazada: uso obligatorio del bastión PAM con grabación de sesión y MFA.',
      ja: '不十分のため却下。セッション録画およびMFA付きのPAMバスティオン経由が必須。',
    },
    riskLevel: 'critical',
    expiryDate: '2026-12-31',
    status: 'rejected',
  },
];

export const INITIAL_MCO_ITEMS: McoInfrastructureItem[] = [
  {
    id: 'MCO-01',
    assetName: 'PA-5450-HA-CLUSTER-01',
    category: 'firewall',
    vendorStack: 'Palo Alto PAN-OS 11.1 · Panorama HA',
    uptimePct: 99.99,
    openIncidents: 0,
    activeTicketTitle: {
      fr: 'Supervision active HA & mise à niveau mineure du contenu menaces sans coupure',
      en: 'Active HA supervision & hitless threat-content minor update',
      de: 'Aktive HA-Überwachung & unterbrechungsfreies Threat-Content-Update',
      es: 'Supervisión HA activa y actualización menor de firmas sin corte',
      ja: 'HA常時監視および無停止脅威シグネチャ更新',
    },
    activityType: 'monitoring',
    ticketStatus: 'resolved',
    slaTarget: '99.95% · GTI 15m',
  },
  {
    id: 'MCO-02',
    assetName: 'F5-BIGIP-LTM-ASM-DMZ02',
    category: 'load_balancer',
    vendorStack: 'F5 BIG-IP LTM / AWAF / APM',
    uptimePct: 99.97,
    openIncidents: 1,
    activeTicketTitle: {
      fr: 'Résolution problème latence négociation TLS sur pool API et ajustement iRule',
      en: 'Resolving TLS handshake latency problem on API pool & iRule tuning',
      de: 'Behebung von TLS-Handshake-Latenz im API-Pool & iRule-Optimierung',
      es: 'Resolución de latencia en negociación TLS de pool API y ajuste iRule',
      ja: 'APIプールTLSハンドシェイク遅延問題の調査・解決およびiRule調整',
    },
    activityType: 'incident_problem',
    ticketStatus: 'in_progress',
    slaTarget: '99.95% · GTR 2h',
  },
  {
    id: 'MCO-03',
    assetName: 'FGT-3500F / CP-QUANTUM-EDGE',
    category: 'firewall',
    vendorStack: 'Fortinet FortiGate + Check Point R81.20',
    uptimePct: 99.98,
    openIncidents: 1,
    activeTicketTitle: {
      fr: 'Installation et configuration paire de pare-feu filiale avec synchronisation IPS',
      en: 'Installation & configuration of branch firewall pair with IPS policy sync',
      de: 'Installation & Konfiguration eines Standort-Firewall-Paares mit IPS-Sync',
      es: 'Instalación y configuración de par de cortafuegos de sede con sincronización IPS',
      ja: '拠点ファイアウォール冗長ペアの導入・構成およびIPSポリシー同期',
    },
    activityType: 'install_config',
    ticketStatus: 'open',
    slaTarget: '99.90% · GTR 4h',
  },
  {
    id: 'MCO-04',
    assetName: 'DC-SPINE-LEAF-NXOS-EOS',
    category: 'lan_datacenter',
    vendorStack: 'Cisco Nexus + Arista EOS · OSPF / BGP / VXLAN EVPN',
    uptimePct: 99.99,
    openIncidents: 0,
    activeTicketTitle: {
      fr: 'Supervision télémétrie BGP EVPN et validation bascule lien inter-datacenter',
      en: 'BGP EVPN telemetry monitoring & inter-datacenter failover validation',
      de: 'BGP-EVPN-Telemetrieüberwachung & Inter-Rechenzentrum-Failover-Test',
      es: 'Supervisión de telemetría BGP EVPN y validación de conmutación entre centros',
      ja: 'BGP EVPNテレメトリ監視およびデータセンター間フェイルオーバー検証',
    },
    activityType: 'monitoring',
    ticketStatus: 'resolved',
    slaTarget: '99.99% · GTI 10m',
  },
];

export const INITIAL_AUDIT_FINDINGS: AuditFindingItem[] = [
  {
    id: 'AUD-01',
    auditCode: 'AUD-EXT-2026-04',
    auditType: 'external',
    auditorBody: {
      fr: 'Audit Externe Certification ISO 27001 / NIS2',
      en: 'External ISO 27001 / NIS2 Certification Audit',
      de: 'Externes ISO-27001- / NIS2-Zertifizierungsaudit',
      es: 'Auditoría Externa de Certificación ISO 27001 / NIS2',
      ja: '外部 ISO 27001・NIS2 認証監査',
    },
    recommendation: {
      fr: 'Automatiser la revue trimestrielle des règles de filtrage inter-zones et archiver la preuve signée.',
      en: 'Automate quarterly inter-zone firewall rule reviews and retain signed verification evidence.',
      de: 'Quartalsweise Prüfung von Inter-Zonen-Firewall-Regeln automatisieren und signierte Nachweise archivieren.',
      es: 'Automatizar la revisión trimestral de reglas entre zonas y conservar evidencia firmada.',
      ja: 'ゾーン間ファイアウォールルールの四半期レビューを自動化し、署名済み証跡を保管すること。',
    },
    framework: 'ISO 27001 · NIS2 · NIST CSF DE.CM',
    severity: 'high',
    dueDate: '2027-01-20',
    progressPct: 75,
    status: 'in_remediation',
  },
  {
    id: 'AUD-02',
    auditCode: 'AUD-INT-2026-11',
    auditType: 'internal',
    auditorBody: {
      fr: 'Inspection Générale · Audit Interne SI',
      en: 'Internal Audit · IT Security Control Review',
      de: 'Interne Revision · IT-Sicherheitsprüfung',
      es: 'Auditoría Interna · Revisión de Controles TI',
      ja: '内部監査部門・ITセキュリティ統制監査',
    },
    recommendation: {
      fr: 'Généraliser la journalisation centralisée SIEM des équipements F5 AWAF et commutateurs Arista.',
      en: 'Extend centralized SIEM log forwarding to all F5 AWAF modules and Arista datacenter switches.',
      de: 'Zentrale SIEM-Protokollierung auf alle F5-AWAF-Module und Arista-Switches ausweiten.',
      es: 'Extender el reenvío centralizado al SIEM para todos los módulos F5 AWAF y switches Arista.',
      ja: '全F5 AWAFモジュールおよびAristaスイッチのSIEM集中ログ転送を網羅すること。',
    },
    framework: 'PSSI · ANSSI · NIST SP 800-53 AU-6',
    severity: 'medium',
    dueDate: '2026-12-28',
    progressPct: 100,
    status: 'verified_closed',
  },
  {
    id: 'AUD-03',
    auditCode: 'AUD-EXT-2026-09',
    auditType: 'external',
    auditorBody: {
      fr: 'Audit Intrusion & Résilience DORA / EBIOS-RM',
      en: 'External Penetration Test & DORA / EBIOS-RM Resilience Audit',
      de: 'Externer Penetrationstest & DORA- / EBIOS-RM-Resilienzaudit',
      es: 'Auditoría Externa de Intrusión y Resiliencia DORA / EBIOS-RM',
      ja: '外部ペネトレーションテストおよびDORA・EBIOS-RM耐性監査',
    },
    recommendation: {
      fr: 'Renforcer le cloisonnement est-ouest VXLAN/EVPN et activer le filtrage strict des sessions d’administration OOB.',
      en: 'Harden east-west VXLAN/EVPN segmentation and enforce strict OOB management plane filtering.',
      de: 'Ost-West-Segmentierung in VXLAN/EVPN härten und strikte OOB-Management-Filterung aktivieren.',
      es: 'Reforzar la segmentación este-oeste VXLAN/EVPN y aplicar filtrado estricto al plano de gestión OOB.',
      ja: 'VXLAN/EVPNの東西セグメンテーションを強化し、OOB管理プレーンの厳格フィルタを適用すること。',
    },
    framework: 'DORA · EBIOS-RM · NIST SP 800-53 SC-7',
    severity: 'critical',
    dueDate: '2027-01-10',
    progressPct: 45,
    status: 'open',
  },
];

export const INITIAL_SECURITY_GUIDES: SecurityGuideItem[] = [
  {
    id: 'STD-01',
    docCode: 'STD-FW-2026',
    version: 'v4.2',
    title: {
      fr: 'Standard de durcissement Pare-feu (Palo Alto, Fortinet, Check Point)',
      en: 'Multi-Vendor Firewall Hardening Standard (Palo Alto, Fortinet, Check Point)',
      de: 'Firewall-Härtungsstandard (Palo Alto, Fortinet, Check Point)',
      es: 'Estándar de endurecimiento de cortafuegos (Palo Alto, Fortinet, Check Point)',
      ja: 'マルチベンダーファイアウォール強化標準（Palo Alto・Fortinet・Check Point）',
    },
    audience: {
      fr: 'Ingénieurs Sécurité & Équipes MCO',
      en: 'Security Engineers & MCO Run Teams',
      de: 'Sicherheitsingenieure & Betriebsteams',
      es: 'Ingenieros de Seguridad y Equipos MCO',
      ja: 'セキュリティエンジニアおよび保守運用チーム',
    },
    summary: {
      fr: 'Définit les règles de nommage, la journalisation Syslog TLS, le refus par défaut, l’inspection IPS et les contrôles de niveau 1.',
      en: 'Defines naming conventions, TLS Syslog forwarding, default-deny architecture, IPS inspection, and Level-1 control hooks.',
      de: 'Definiert Namenskonventionen, TLS-Syslog, Default-Deny-Prinzip, IPS-Prüfung und Stufe-1-Kontrollen.',
      es: 'Define nomenclatura, envío Syslog TLS, denegación por defecto, inspección IPS y controles de nivel 1.',
      ja: '命名規約、TLS Syslog転送、デフォルト拒否原則、IPS検査、レベル1定期点検基準を定義。',
    },
    keyClauses: {
      fr: [
        'Administration exclusivement via réseau OOB dédié, MFA et bastion PAM.',
        'Politique « Deny All » explicite journalisée en fin de matrice sur chaque VDOM/VSYS.',
        'Revue trimestrielle des objets inutilisés et validation préalable de toute dérogation.',
      ],
      en: [
        'Management strictly restricted to dedicated OOB network, MFA, and PAM bastion.',
        'Explicit logged Deny-All cleanup rule enforced at the bottom of every VDOM/VSYS.',
        'Quarterly unused-object cleanup and mandatory waiver approval before policy exceptions.',
      ],
      de: [
        'Administration ausschließlich über dediziertes OOB-Netz, MFA und PAM-Bastion.',
        'Explizite protokollierte Deny-All-Regel am Ende jeder VDOM/VSYS-Richtlinie.',
        'Quartalsweise Bereinigung ungenutzter Objekte und Pflichtfreigabe für Ausnahmen.',
      ],
      es: [
        'Administración restringida a red OOB dedicada, MFA y bastión PAM.',
        'Regla explícita Deny-All con registro al final de cada VDOM/VSYS.',
        'Limpieza trimestral de objetos sin uso y aprobación previa para toda excepción.',
      ],
      ja: [
        '管理アクセスは専用OOBネットワーク、MFA、PAMバスティオン経由に厳格限定。',
        '全VDOM/VSYS末尾にログ記録付き明示的Deny-Allルールを必須設定。',
        '四半期ごとの未使用オブジェクト棚卸しと例外適用前の事前承認を義務化。',
      ],
    },
    reviewCycle: {
      fr: 'Revue semestrielle · Prochaine : 2027-06',
      en: 'Semi-annual review · Next: 2027-06',
      de: 'Halbjährliche Prüfung · Nächste: 2027-06',
      es: 'Revisión semestral · Próxima: 2027-06',
      ja: '半年ごと改定・次回 2027-06',
    },
    published: true,
  },
  {
    id: 'STD-02',
    docCode: 'STD-ADC-F5-2026',
    version: 'v3.5',
    title: {
      fr: 'Guide de sécurité Répartition de charge & WAF F5 BIG-IP',
      en: 'F5 BIG-IP Load Balancing & WAF Security Standard',
      de: 'Sicherheitsleitfaden F5 BIG-IP Load Balancing & WAF',
      es: 'Guía de seguridad de balanceo de carga y WAF F5 BIG-IP',
      ja: 'F5 BIG-IP 負荷分散およびWAFセキュリティ標準ガイド',
    },
    audience: {
      fr: 'Équipes Applicatives, Réseau & SOC',
      en: 'Application, Network & SOC Teams',
      de: 'Applikations-, Netzwerk- & SOC-Teams',
      es: 'Equipos de Aplicaciones, Red y SOC',
      ja: 'アプリ・ネットワーク・SOCチーム',
    },
    summary: {
      fr: 'Encadre les profils TLS 1.3, la protection OWASP AWAF, la sécurisation des iRules et la haute disponibilité active-standby.',
      en: 'Covers TLS 1.3 cipher profiles, OWASP AWAF enforcement, iRule code review, and active-standby high availability.',
      de: 'Regelt TLS-1.3-Profile, OWASP-AWAF-Schutz, iRule-Prüfung und Aktiv-Passiv-Hochverfügbarkeit.',
      es: 'Regula perfiles TLS 1.3, protección OWASP AWAF, revisión de iRules y alta disponibilidad.',
      ja: 'TLS 1.3暗号プロファイル、OWASP AWAF保護、iRule監査、冗長構成基準を規定。',
    },
    keyClauses: {
      fr: [
        'Suite cryptographique TLS 1.3 prioritaire avec HSTS et OCSP Stapling activés.',
        'Revue de sécurité obligatoire sur toute iRule manipulant les en-têtes HTTP ou sessions.',
        'Sauvegarde UCS chiffrée quotidienne et test semestriel de bascule HA.',
      ],
      en: [
        'TLS 1.3 preferred cipher suite with HSTS and OCSP Stapling enabled on public VIPs.',
        'Mandatory security review on every custom iRule inspecting HTTP headers or sessions.',
        'Daily encrypted UCS archive backup and semi-annual HA failover verification.',
      ],
      de: [
        'TLS-1.3-Präferenz mit aktiviertem HSTS und OCSP-Stapling auf öffentlichen VIPs.',
        'Verpflichtende Sicherheitsprüfung für jede iRule zur Verarbeitung von HTTP-Headern.',
        'Tägliche verschlüsselte UCS-Sicherung und halbjährlicher HA-Failover-Test.',
      ],
      es: [
        'Cifrado preferente TLS 1.3 con HSTS y OCSP Stapling activos en VIPs públicos.',
        'Revisión de seguridad obligatoria en toda iRule que procese cabeceras o sesiones.',
        'Copia de seguridad UCS cifrada diaria y prueba semestral de conmutación HA.',
      ],
      ja: [
        '公開VIPではTLS 1.3優先、HSTSおよびOCSPステープリングを必須有効化。',
        'HTTPヘッダやセッションを扱う全カスタムiRuleに対する事前セキュリティ審査。',
        '暗号化UCSバックアップの日次取得および半年ごとのHA切替試験を実施。',
      ],
    },
    reviewCycle: {
      fr: 'Revue annuelle · Prochaine : 2027-09',
      en: 'Annual review · Next: 2027-09',
      de: 'Jährliche Prüfung · Nächste: 2027-09',
      es: 'Revisión anual · Próxima: 2027-09',
      ja: '年次改定・次回 2027-09',
    },
    published: true,
  },
  {
    id: 'STD-03',
    docCode: 'STD-DC-LAN-2026',
    version: 'v2.4',
    title: {
      fr: 'Guide d’architecture sécurisée LAN Datacenter (Cisco, Arista, OSPF/BGP, VXLAN/EVPN)',
      en: 'Secure Datacenter LAN Architecture Guide (Cisco, Arista, OSPF/BGP, VXLAN/EVPN)',
      de: 'Architekturleitfaden sicheres Rechenzentrums-LAN (Cisco, Arista, OSPF/BGP, VXLAN/EVPN)',
      es: 'Guía de arquitectura segura LAN Datacenter (Cisco, Arista, OSPF/BGP, VXLAN/EVPN)',
      ja: 'データセンターLANセキュア設計ガイド（Cisco・Arista・OSPF/BGP・VXLAN/EVPN）',
    },
    audience: {
      fr: 'Architectes Réseau & Ingénieurs Infrastructure',
      en: 'Network Architects & Infrastructure Engineers',
      de: 'Netzwerkarchitekten & Infrastruktur-Ingenieure',
      es: 'Arquitectos de Red e Ingenieros de Infraestructura',
      ja: 'ネットワークアーキテクトおよび基盤エンジニア',
    },
    summary: {
      fr: 'Définit la topologie Spine-Leaf sécurisée, le filtrage BGP/OSPF, la ségrégation VRF/VNI et le durcissement Control Plane.',
      en: 'Specifies resilient Spine-Leaf fabrics, BGP/OSPF filtering, VRF/VNI tenant isolation, and Control Plane policing.',
      de: 'Spezifiziert Spine-Leaf-Topologien, BGP/OSPF-Filterung, VRF/VNI-Trennung und Control-Plane-Schutz.',
      es: 'Especifica topologías Spine-Leaf, filtrado BGP/OSPF, aislamiento VRF/VNI y protección del plano de control.',
      ja: 'Spine-Leaf構成、BGP/OSPF経路制御、VRF/VNI分離、コントロールプレーン保護を規定。',
    },
    keyClauses: {
      fr: [
        'Authentification cryptographique des adjacences OSPF et sessions eBGP/iBGP.',
        'Protection CoPP (Control Plane Policing) et désactivation des ports non affectés.',
        'Cloisonnement strict des VNI VXLAN/EVPN avec passage obligatoire par pare-feu pour les flux inter-VRF.',
      ],
      en: [
        'Cryptographic authentication on all OSPF adjacencies and eBGP/iBGP peering sessions.',
        'Control Plane Policing (CoPP) enabled and unused switch ports administratively shut down.',
        'Strict VXLAN/EVPN VNI segregation forcing inter-VRF traffic through perimeter firewalls.',
      ],
      de: [
        'Kryptografische Authentifizierung aller OSPF-Nachbarschaften und BGP-Sitzungen.',
        'Control Plane Policing (CoPP) aktiv und ungenutzte Switch-Ports administrativ deaktiviert.',
        'Strikte VXLAN/EVPN-VNI-Trennung mit zwingender Firewall-Prüfung zwischen VRFs.',
      ],
      es: [
        'Autenticación criptográfica en todas las adyacencias OSPF y sesiones BGP.',
        'Control Plane Policing (CoPP) activo y puertos sin uso deshabilitados administrativamente.',
        'Segregación estricta de VNI VXLAN/EVPN con inspección obligatoria por cortafuegos entre VRFs.',
      ],
      ja: [
        '全OSPF隣接関係およびeBGP/iBGPピアに対する暗号認証を必須化。',
        'コントロールプレーンポリシング（CoPP）有効化および未使用ポートの停止。',
        'VXLAN/EVPN VNIを厳格分離し、VRF間通信は必ずファイアウォール経由で検査。',
      ],
    },
    reviewCycle: {
      fr: 'Revue annuelle · Prochaine : 2027-11',
      en: 'Annual review · Next: 2027-11',
      de: 'Jährliche Prüfung · Nächste: 2027-11',
      es: 'Revisión anual · Próxima: 2027-11',
      ja: '年次改定・次回 2027-11',
    },
    published: true,
  },
  {
    id: 'STD-04',
    docCode: 'STD-PQC-QKD-2026',
    version: 'v1.4',
    title: {
      fr: 'Standard Cryptographie Post-Quantique (PQC) & Distribution Quantique de Clés (QKD)',
      en: 'Post-Quantum Cryptography (PQC) & Quantum Key Distribution (QKD) Standard',
      de: 'Standard für Post-Quanten-Kryptografie (PQC) & Quantenschlüsselverteilung (QKD)',
      es: 'Estándar de Criptografía Poscuántica (PQC) y Distribución Cuántica de Claves (QKD)',
      ja: '耐量子計算機暗号（PQC）および量子鍵配送（QKD）標準ガイド',
    },
    audience: {
      fr: 'Architectes Sécurité, Équipes Cryptographie & Réseau Optique',
      en: 'Security Architects, Cryptography & Optical Network Teams',
      de: 'Sicherheitsarchitekten, Kryptografie- & Glasfaser-Teams',
      es: 'Arquitectos de Seguridad, Criptografía y Redes Ópticas',
      ja: 'セキュリティアーキテクト・暗号および光ネットワーク担当',
    },
    summary: {
      fr: 'Encadre l’hybridation triple Classique + PQC (NIST FIPS 203/204/205) + QKD optique (ETSI GS QKD 014/015, DV/CV/TF-QKD, EuroQCI) avec bascule automatique sur seuil QBER > 11 %.',
      en: 'Mandates triple-hybrid Classical + PQC (NIST FIPS 203/204/205) + Optical QKD (ETSI GS QKD 014/015, DV/CV/TF-QKD, EuroQCI) with automatic failover when QBER exceeds 11%.',
      de: 'Regelt dreifach-hybride Klassisch + PQC (NIST FIPS 203/204/205) + Optische QKD (ETSI GS QKD 014/015, DV/CV/TF-QKD, EuroQCI) mit automatischem Failover bei QBER > 11 %.',
      es: 'Establece hibridación triple Clásica + PQC (NIST FIPS 203/204/205) + QKD óptica (ETSI GS QKD 014/015, DV/CV/TF-QKD, EuroQCI) con conmutación automática si QBER supera 11 %.',
      ja: '従来暗号＋PQC（NIST FIPS 203/204/205）＋光QKD（ETSI GS QKD 014/015・DV/CV/TF-QKD・EuroQCI）の三重ハイブリッドおよびQBER 11%超過時の自動切替を規定。',
    },
    keyClauses: {
      fr: [
        'Échange de clés hybride X25519 + ML-KEM-768/1024 (FIPS 203) et secours non-réseau HQC-192.',
        'Signature de certificats, firmwares et journaux WORM en ML-DSA-65/87 (FIPS 204) et SLH-DSA (FIPS 205).',
        'Combinaison de clés BSI CatKDF (HKDF-SHA384) fusionnant X25519 + ML-KEM-1024 + clés QKD ETSI 014 sur fibre noire inter-datacenters.',
      ],
      en: [
        'Hybrid X25519 + ML-KEM-768/1024 (FIPS 203) key exchange paired with HQC-192 non-lattice backup.',
        'ML-DSA-65/87 (FIPS 204) and SLH-DSA (FIPS 205) signatures for certificates, firmware, and WORM audit logs.',
        'BSI CatKDF (HKDF-SHA384) combiner mixing X25519 + ML-KEM-1024 + ETSI 014 QKD keys across inter-datacenter dark fiber.',
      ],
      de: [
        'Hybrider Schlüsselaustausch X25519 + ML-KEM-768/1024 (FIPS 203) mit HQC-192 als Nicht-Gitter-Reserve.',
        'Signaturen für Zertifikate, Firmware und WORM-Protokolle mit ML-DSA-65/87 (FIPS 204) und SLH-DSA (FIPS 205).',
        'BSI-CatKDF-Kombinator (HKDF-SHA384) aus X25519 + ML-KEM-1024 + ETSI-014-QKD-Schlüsseln über Dark Fiber.',
      ],
      es: [
        'Intercambio híbrido X25519 + ML-KEM-768/1024 (FIPS 203) con respaldo HQC-192 fuera de retículos.',
        'Firmas ML-DSA-65/87 (FIPS 204) y SLH-DSA (FIPS 205) para certificados, firmware y registros WORM.',
        'Combinador BSI CatKDF (HKDF-SHA384) que mezcla X25519 + ML-KEM-1024 + claves QKD ETSI 014 sobre fibra oscura.',
      ],
      ja: [
        'X25519＋ML-KEM-768/1024（FIPS 203）ハイブリッド鍵交換および非格子系HQC-192バックアップを必須化。',
        '証明書・ファームウェア・WORM監査ログにML-DSA-65/87（FIPS 204）およびSLH-DSA（FIPS 205）署名を適用。',
        'データセンター間ダークファイバ上でX25519＋ML-KEM-1024＋ETSI 014 QKD鍵をBSI CatKDF（HKDF-SHA384）で結合。',
      ],
    },
    reviewCycle: {
      fr: 'Revue semestrielle · Prochaine : 2027-06',
      en: 'Semi-annual review · Next: 2027-06',
      de: 'Halbjährliche Prüfung · Nächste: 2027-06',
      es: 'Revisión semestral · Próxima: 2027-06',
      ja: '半年ごと改定・次回 2027-06',
    },
    published: true,
  },
];

export const INITIAL_INNOVATION_PROPOSALS: InnovationProposalItem[] = [
  {
    id: 'INN-01',
    title: {
      fr: 'Automatisation GitOps des politiques pare-feu & contrôles de niveau 1',
      en: 'GitOps Automation for Multi-Vendor Firewall Policies & Level-1 Checks',
      de: 'GitOps-Automatisierung für Firewall-Richtlinien & Stufe-1-Prüfungen',
      es: 'Automatización GitOps de políticas de cortafuegos y controles Nivel 1',
      ja: 'マルチベンダーFWポリシーおよびレベル1点検のGitOps自動化',
    },
    domain: {
      fr: 'Pare-feu & Conformité PSSI',
      en: 'Firewalls & Policy Compliance',
      de: 'Firewalls & Richtlinienkonformität',
      es: 'Cortafuegos y Cumplimiento',
      ja: 'ファイアウォール・ポリシー統制',
    },
    securityGain: {
      fr: 'Détection pré-MEP de 100 % des dérives PSSI avant déploiement.',
      en: 'Pre-deployment detection of 100% of policy drifts prior to change commit.',
      de: 'Erkennung von 100 % aller Richtlinienabweichungen vor dem Produktivgang.',
      es: 'Detección previa a producción del 100 % de desviaciones de política.',
      ja: '本番適用前にポリシー逸脱の100%を事前検出。',
    },
    qualityGain: {
      fr: 'Zéro erreur de saisie manuelle et traçabilité d’audit complète.',
      en: 'Eliminates manual rule entry errors with complete audit traceability.',
      de: 'Vermeidet manuelle Eingabefehler bei lückenloser Audit-Nachvollziehbarkeit.',
      es: 'Elimina errores manuales y asegura trazabilidad completa de auditoría.',
      ja: '手作業設定ミスを排除し、完全な監査証跡を確保。',
    },
    performanceGain: {
      fr: '-65 % sur le délai moyen d’instruction et mise en œuvre des flux.',
      en: '65% reduction in average flow change lead time.',
      de: '65 % kürzere Durchlaufzeit bei Firewall-Regeländerungen.',
      es: 'Reducción del 65 % en el plazo medio de implementación de flujos.',
      ja: '通信ルール変更の所要時間を平均65%短縮。',
    },
    opexImpact: {
      fr: '-28 % de charge MCO récurrente sur le périmètre filtrage.',
      en: '28% lower recurring MCO effort across firewall operations.',
      de: '28 % geringerer laufender Betriebsaufwand im Firewall-Betrieb.',
      es: 'Reducción del 28 % en el coste operativo recurrente de MCO.',
      ja: 'ファイアウォール定常運用コストを28%削減。',
    },
    endorsed: true,
  },
  {
    id: 'INN-02',
    title: {
      fr: 'Déchargement eBPF/XDP en amont des clusters F5 & pare-feu périmétriques',
      en: 'eBPF/XDP Pre-Filtering Ahead of F5 Clusters & Perimeter Firewalls',
      de: 'eBPF/XDP-Vorfilterung vor F5-Clustern & Perimeter-Firewalls',
      es: 'Prefiltrado eBPF/XDP delante de clústeres F5 y cortafuegos perimetrales',
      ja: 'F5クラスタ・境界FW前段へのeBPF/XDPオフロード導入',
    },
    domain: {
      fr: 'Performance, DDoS & Coûts',
      en: 'Performance, DDoS & Cost Optimization',
      de: 'Leistung, DDoS & Kostenoptimierung',
      es: 'Rendimiento, DDoS y Optimización de Costes',
      ja: '性能・DDoS対策・コスト最適化',
    },
    securityGain: {
      fr: 'Absorption instantanée des flux volumétriques et ASN à haut risque.',
      en: 'Wire-speed drop of volumetric floods and high-risk ASN traffic.',
      de: 'Sofortige Abwehr volumetrischer Angriffe und riskanter ASN-Quellen.',
      es: 'Bloqueo instantáneo de ataques volumétricos y ASN de alto riesgo.',
      ja: '大容量攻撃および高リスクASN通信をラインレートで遮断。',
    },
    qualityGain: {
      fr: 'Préservation de la disponibilité des applications critiques lors des pics.',
      en: 'Protects critical application availability during traffic surges.',
      de: 'Sichert die Verfügbarkeit kritischer Anwendungen bei Lastspitzen.',
      es: 'Preserva la disponibilidad de aplicaciones críticas ante picos de carga.',
      ja: 'トラフィック急増時も重要業務アプリの安定稼働を維持。',
    },
    performanceGain: {
      fr: '-40 % de charge CPU sur les boîtiers commerciaux en pointe.',
      en: '40% peak CPU offload on commercial perimeter appliances.',
      de: '40 % geringere Spitzen-CPU-Last auf kommerziellen Appliances.',
      es: 'Descarga del 40 % de CPU en pico sobre equipos comerciales.',
      ja: 'ピーク時の商用アプライアンスCPU負荷を40%軽減。',
    },
    opexImpact: {
      fr: 'Report de 24 mois du renouvellement capacitaire des licences matérielles.',
      en: 'Defers hardware capacity license upgrades by 24 months.',
      de: 'Verschiebt kostenintensive Kapazitäts-Upgrades um 24 Monate.',
      es: 'Pospone 24 meses las ampliaciones de licencias y hardware.',
      ja: 'ハードウェア増設・ライセンス拡張投資を24か月先送り可能。',
    },
    endorsed: false,
  },
];

export const INITIAL_TECH_WATCH: TechWatchItem[] = [
  {
    id: 'TW-01',
    topic: {
      fr: 'Cryptographie hybride Post-Quantique (ML-KEM / ML-DSA) sur passerelles VPN & F5',
      en: 'Hybrid Post-Quantum Cryptography (ML-KEM / ML-DSA) on VPN & F5 Gateways',
      de: 'Hybride Post-Quanten-Kryptografie (ML-KEM / ML-DSA) auf VPN- & F5-Gateways',
      es: 'Criptografía híbrida poscuántica (ML-KEM / ML-DSA) en pasarelas VPN y F5',
      ja: 'VPN・F5ゲートウェイにおけるハイブリッド耐量子暗号（ML-KEM/ML-DSA）',
    },
    category: {
      fr: 'Cryptographie & Conformité ANSSI / NIST',
      en: 'Cryptography & NIST / ANSSI Standards',
      de: 'Kryptografie & NIST-/ANSSI-Standards',
      es: 'Criptografía y Estándares NIST / ANSSI',
      ja: '暗号技術・NIST/ANSSI標準',
    },
    assessment: {
      fr: 'Maturation rapide des piles TLS 1.3 hybrides ; impact latence inférieur à 2 ms en laboratoire.',
      en: 'Hybrid TLS 1.3 stacks maturing rapidly; sub-2 ms handshake overhead verified in lab.',
      de: 'Hybride TLS-1.3-Stacks reifen rasch; Latenz-Overhead unter 2 ms im Labor bestätigt.',
      es: 'Maduración rápida de pilas TLS 1.3 híbridas; sobrecarga inferior a 2 ms en laboratorio.',
      ja: 'ハイブリッドTLS 1.3の実装が急速に成熟。検証環境での遅延増加は2ms未満。',
    },
    recommendation: {
      fr: 'Lancer un pilote sur les flux inter-datacenters sensibles au T2.',
      en: 'Launch a Q2 pilot on sensitive inter-datacenter links.',
      de: 'Pilotprojekt im Q2 auf sensiblen Inter-Rechenzentrums-Strecken starten.',
      es: 'Iniciar piloto en el T2 sobre enlaces sensibles entre centros de datos.',
      ja: '第2四半期に重要データセンター間回線での試験導入を推奨。',
    },
    adoption: 'pilot',
    updatedDate: '2026-12-14',
  },
  {
    id: 'TW-02',
    topic: {
      fr: 'Micro-segmentation Zero-Trust & automatisation VXLAN/EVPN multi-locataires',
      en: 'Zero-Trust Micro-Segmentation & Automated Multi-Tenant VXLAN/EVPN',
      de: 'Zero-Trust-Mikrosegmentierung & automatisiertes Mandanten-VXLAN/EVPN',
      es: 'Microsegmentación Zero-Trust y automatización VXLAN/EVPN multiinquilino',
      ja: 'ゼロトラスト・マイクロセグメンテーションおよびVXLAN/EVPN自動化',
    },
    category: {
      fr: 'Architecture LAN Datacenter',
      en: 'Datacenter LAN Architecture',
      de: 'Rechenzentrums-LAN-Architektur',
      es: 'Arquitectura LAN Centro de Datos',
      ja: 'データセンターLANアーキテクチャ',
    },
    assessment: {
      fr: 'Standard éprouvé sur Cisco Nexus et Arista EOS pour isoler les environnements critiques et réduire les mouvements latéraux.',
      en: 'Production-proven on Cisco Nexus and Arista EOS to contain lateral movement across critical zones.',
      de: 'Auf Cisco Nexus und Arista EOS bewährt zur Eindämmung lateraler Bewegungen in kritischen Zonen.',
      es: 'Probado en producción sobre Cisco Nexus y Arista EOS para contener movimientos laterales.',
      ja: 'Cisco Nexus・Arista EOSで実績豊富。重要領域の横展開防止に高い効果。',
    },
    recommendation: {
      fr: 'Adopter comme schéma de référence sur tout nouveau pod datacenter.',
      en: 'Adopt as the reference blueprint for every new datacenter pod.',
      de: 'Als Referenzarchitektur für jeden neuen Rechenzentrums-Pod festlegen.',
      es: 'Adoptar como arquitectura de referencia en cada nuevo pod de centro de datos.',
      ja: '新規データセンターポッドの標準設計として全面採用を推奨。',
    },
    adoption: 'adopt',
    updatedDate: '2026-12-10',
  },
  {
    id: 'TW-03',
    topic: {
      fr: 'Corrélation autonome SOAR assistée par modèles spécialisés pour le triage SOC',
      en: 'Specialized AI-Assisted SOAR Correlation for SOC L1/L2 Triage',
      de: 'Spezialisierte KI-gestützte SOAR-Korrelation für SOC-L1/L2-Triage',
      es: 'Correlación SOAR asistida por modelos especializados para triaje SOC',
      ja: 'SOC一次・二次トリアージ向け特化型AI支援SOAR相関分析',
    },
    category: {
      fr: 'Supervision & Résolution d’incidents',
      en: 'Monitoring & Incident Resolution',
      de: 'Überwachung & Störungsbehebung',
      es: 'Supervisión y Resolución de Incidentes',
      ja: '監視およびインシデント対応',
    },
    assessment: {
      fr: 'Gains prometteurs sur le temps de qualification ; encadrement strict requis sur la souveraineté et la validation humaine.',
      en: 'Promising triage speedups; requires strict data sovereignty boundaries and human-in-the-loop approval.',
      de: 'Vielversprechende Beschleunigung; strenge Vorgaben zu Datensouveränität und menschlicher Freigabe nötig.',
      es: 'Mejoras prometedoras en tiempo de calificación; exige soberanía del dato y validación humana.',
      ja: 'トリアージ高速化が期待できる一方、データ主権と人手承認の厳格な統制が必須。',
    },
    recommendation: {
      fr: 'Maintenir en veille active avec tests isolés hors données de production.',
      en: 'Keep under active watch with isolated non-production lab benchmarks.',
      de: 'Unter aktiver Beobachtung mit isolierten Labortests außerhalb der Produktion halten.',
      es: 'Mantener en vigilancia activa con pruebas aisladas fuera de producción.',
      ja: '本番データを隔離した検証環境で継続監視・評価を継続。',
    },
    adoption: 'monitor',
    updatedDate: '2026-12-08',
  },
];

export const INITIAL_ARCHITECTURE_DELIVERIES: ArchitectureDeliveryItem[] = [
  {
    id: 'ARC-01',
    code: 'ARCH-PERIM-2026',
    title: {
      fr: 'Refonte périmètre Internet & DMZ haute disponibilité multi-constructeurs',
      en: 'High-Availability Multi-Vendor Internet Perimeter & DMZ Redesign',
      de: 'Hochverfügbare herstellerübergreifende Internet-Perimeter- & DMZ-Architektur',
      es: 'Rediseño perimetral de Internet y DMZ en alta disponibilidad multifabricante',
      ja: 'マルチベンダー高可用インターネット境界およびDMZ再設計',
    },
    stack: 'Palo Alto · Fortinet · Check Point · F5 BIG-IP',
    referentRole: {
      fr: 'Référent implémentation & validation sécurité',
      en: 'Implementation authority & security sign-off',
      de: 'Implementierungsreferenz & Sicherheitsfreigabe',
      es: 'Referente de implementación y validación de seguridad',
      ja: '実装リファレントおよびセキュリティ最終承認',
    },
    deliverable: {
      fr: 'Dossier HLD/LLD, matrice de flux validée et plan de bascule zéro coupure',
      en: 'HLD/LLD blueprint, verified flow matrix, and zero-downtime cutover plan',
      de: 'HLD/LLD-Entwurf, geprüfte Flussmatrix und unterbrechungsfreier Migrationsplan',
      es: 'Diseño HLD/LLD, matriz de flujos validada y plan de migración sin corte',
      ja: 'HLD/LLD設計書、検証済み通信マトリクス、無停止切替計画',
    },
    stage: 'build',
  },
  {
    id: 'ARC-02',
    code: 'ARCH-DC-FAB-2026',
    title: {
      fr: 'Fabric LAN Datacenter Spine-Leaf avec routage OSPF/BGP et overlay VXLAN/EVPN',
      en: 'Spine-Leaf Datacenter LAN Fabric with OSPF/BGP & VXLAN/EVPN Overlay',
      de: 'Spine-Leaf-Rechenzentrums-LAN-Fabric mit OSPF/BGP & VXLAN/EVPN',
      es: 'Fabric LAN Datacenter Spine-Leaf con OSPF/BGP y overlay VXLAN/EVPN',
      ja: 'OSPF/BGPおよびVXLAN/EVPN採用Spine-LeafデータセンターLAN基盤',
    },
    stack: 'Cisco Nexus · Arista EOS · OSPF · BGP · VXLAN/EVPN',
    referentRole: {
      fr: 'Conception d’architecture technique & supervision mise en œuvre',
      en: 'Technical architecture definition & implementation oversight',
      de: 'Technische Architekturdefinition & Umsetzungssteuerung',
      es: 'Definición de arquitectura técnica y supervisión de despliegue',
      ja: '技術アーキテクチャ定義および構築統括',
    },
    deliverable: {
      fr: 'Plan d’adressage VRF/VNI, politiques de routage sécurisées et cahier de recette',
      en: 'VRF/VNI addressing plan, hardened routing policies, and acceptance test book',
      de: 'VRF/VNI-Adressplan, gehärtete Routing-Richtlinien und Abnahmehandbuch',
      es: 'Plan de direccionamiento VRF/VNI, políticas de enrutamiento y plan de pruebas',
      ja: 'VRF/VNI設計書、強化ルーティング方針、受入試験仕様書',
    },
    stage: 'lld',
  },
  {
    id: 'ARC-03',
    code: 'ARCH-WAF-API-2026',
    title: {
      fr: 'Passerelle de publication applicative F5 AWAF & authentification mutuelle TLS',
      en: 'F5 AWAF Application Publishing Gateway & Mutual TLS Architecture',
      de: 'F5-AWAF-Anwendungs-Gateway & Mutual-TLS-Architektur',
      es: 'Pasarela de publicación aplicativa F5 AWAF y TLS mutuo',
      ja: 'F5 AWAFアプリ公開ゲートウェイおよび相互TLS基盤',
    },
    stack: 'F5 BIG-IP LTM/AWAF · TLS 1.3 · PKI · SIEM',
    referentRole: {
      fr: 'Préconisation technique, standards et transfert vers le MCO',
      en: 'Technical prescription, standards authoring & MCO handover',
      de: 'Technische Vorgabe, Standardisierung & Betriebsübergabe',
      es: 'Prescripción técnica, estándares y traspaso a MCO',
      ja: '技術提言、標準策定および保守運用チームへの移管',
    },
    deliverable: {
      fr: 'Modèles de politiques WAF, runbook d’exploitation et tableaux de bord supervision',
      en: 'WAF policy templates, operational runbook, and monitoring dashboards',
      de: 'WAF-Richtlinienvorlagen, Betriebshandbuch und Überwachungs-Dashboards',
      es: 'Plantillas de políticas WAF, manual operativo y cuadros de supervisión',
      ja: 'WAFポリシー雛形、運用手順書、監視ダッシュボード',
    },
    stage: 'run',
  },
  {
    id: 'ARC-04',
    code: 'ARCH-PQC-QKD-2026',
    title: {
      fr: 'Dorsale inter-datacenters Triple-Hybride PQC (ML-KEM/ML-DSA) + QKD Optique (ETSI 014)',
      en: 'Inter-Datacenter Triple-Hybrid PQC (ML-KEM/ML-DSA) + Optical QKD (ETSI 014) Backbone',
      de: 'Inter-Rechenzentrums-Backbone mit Triple-Hybrid PQC (ML-KEM/ML-DSA) + Optischer QKD (ETSI 014)',
      es: 'Red troncal entre centros Triple-Híbrida PQC (ML-KEM/ML-DSA) + QKD Óptica (ETSI 014)',
      ja: 'データセンター間三重ハイブリッドPQC（ML-KEM/ML-DSA）＋光QKD（ETSI 014）バックボーン',
    },
    stack: 'NIST FIPS 203/204/205 · HQC-192 · ETSI GS QKD 014/015 · TF-QKD · EuroQCI',
    referentRole: {
      fr: 'Autorité cryptographique PQC/QKD, intégration HSM & continuité QBER',
      en: 'PQC/QKD cryptography authority, HSM integration & QBER failover assurance',
      de: 'PQC-/QKD-Kryptografie-Autorität, HSM-Integration & QBER-Ausfallsicherheit',
      es: 'Autoridad criptográfica PQC/QKD, integración HSM y continuidad ante QBER',
      ja: 'PQC/QKD暗号統括、HSM統合およびQBER異常時フェイルオーバー保証',
    },
    deliverable: {
      fr: 'Dossier HLD/LLD QKD+PQC, combinateur BSI CatKDF et matrice de bascule fibre/satellite',
      en: 'QKD+PQC HLD/LLD dossier, BSI CatKDF combiner spec, and fiber/LEO failover matrix',
      de: 'QKD+PQC HLD/LLD-Dossier, BSI-CatKDF-Spezifikation und Glasfaser-/LEO-Failover-Matrix',
      es: 'Dossier HLD/LLD QKD+PQC, especificación BSI CatKDF y matriz de respaldo fibra/satélite',
      ja: 'QKD+PQC HLD/LLD設計書、BSI CatKDF仕様、光ファイバ/LEO衛星フェイルオーバー計画',
    },
    stage: 'hld',
  },
];

export const INITIAL_TEAM_TRACKS: TechnicalTeamTrack[] = [
  {
    id: 'TEAM-01',
    teamName: {
      fr: 'Escouade Sécurité Périmétrique & F5',
      en: 'Perimeter Firewall & F5 Load Balancing Squad',
      de: 'Team Perimeter-Firewall & F5-Lastverteilung',
      es: 'Equipo de Cortafuegos Perimetrales y F5',
      ja: '境界ファイアウォール・F5専門チーム',
    },
    leadScope: {
      fr: 'MCO, durcissement pare-feu, changements critiques et gestion d’incidents',
      en: 'MCO, firewall hardening, critical changes, and incident resolution',
      de: 'Laufender Betrieb, Firewall-Härtung, kritische Änderungen und Störungsbehebung',
      es: 'MCO, endurecimiento de cortafuegos, cambios críticos y resolución de incidentes',
      ja: '保守運用、FWハードニング、重要変更、障害解決',
    },
    activeObjective: {
      fr: 'Migration des politiques IPS et renouvellement certificats TLS 1.3 DMZ',
      en: 'IPS policy harmonization and DMZ TLS 1.3 certificate rotation',
      de: 'Harmonisierung der IPS-Richtlinien und DMZ-TLS-1.3-Zertifikatsrotation',
      es: 'Armonización de políticas IPS y rotación de certificados TLS 1.3 en DMZ',
      ja: 'IPSポリシー統合およびDMZ TLS 1.3証明書更新',
    },
    membersCount: 6,
    slaHealthPct: 98,
    completedTasks: 11,
    totalTasks: 14,
  },
  {
    id: 'TEAM-02',
    teamName: {
      fr: 'Équipe Ingénierie LAN Datacenter',
      en: 'Datacenter LAN & Overlay Engineering Team',
      de: 'Rechenzentrums-LAN- & Overlay-Engineering',
      es: 'Equipo de Ingeniería LAN de Centro de Datos',
      ja: 'データセンターLAN・オーバーレイ設計チーム',
    },
    leadScope: {
      fr: 'Définition d’architectures Cisco/Arista, routage OSPF/BGP et déploiement VXLAN/EVPN',
      en: 'Cisco/Arista architecture delivery, OSPF/BGP routing, and VXLAN/EVPN rollout',
      de: 'Cisco/Arista-Architekturumsetzung, OSPF/BGP-Routing und VXLAN/EVPN-Ausbau',
      es: 'Despliegue de arquitecturas Cisco/Arista, enrutamiento OSPF/BGP y VXLAN/EVPN',
      ja: 'Cisco/Arista設計構築、OSPF/BGP制御、VXLAN/EVPN展開',
    },
    activeObjective: {
      fr: 'Cloisonnement VRF inter-pod et recette bascule BGP multi-sites',
      en: 'Inter-pod VRF isolation and multi-site BGP failover acceptance',
      de: 'Inter-Pod-VRF-Trennung und Multi-Site-BGP-Failover-Abnahme',
      es: 'Aislamiento VRF entre pods y pruebas de conmutación BGP multisede',
      ja: 'ポッド間VRF分離および複数拠点BGPフェイルオーバー受入試験',
    },
    membersCount: 4,
    slaHealthPct: 96,
    completedTasks: 7,
    totalTasks: 10,
  },
  {
    id: 'TEAM-03',
    teamName: {
      fr: 'Cellule Contrôles PSSI, Audits & Standards',
      en: 'Security Policy Controls, Audits & Standards Cell',
      de: 'Team Richtlinienkontrollen, Audits & Standards',
      es: 'Célula de Controles de Política, Auditorías y Estándares',
      ja: 'ポリシー統制・監査・標準策定セル',
    },
    leadScope: {
      fr: 'Contrôles périodiques niveau 1, instruction dérogations et suivi des audits',
      en: 'Periodic Level-1 controls, waiver instruction, and audit remediation tracking',
      de: 'Periodische Stufe-1-Kontrollen, Ausnahmenprüfung und Audit-Nachverfolgung',
      es: 'Controles periódicos nivel 1, instrucción de excepciones y seguimiento de auditorías',
      ja: 'レベル1定期点検、例外申請審査、監査是正進捗管理',
    },
    activeObjective: {
      fr: 'Clôture des constats d’audit ISO 27001/NIS2 et publication du guide LAN v2.4',
      en: 'Closing ISO 27001/NIS2 audit findings and publishing LAN Guide v2.4',
      de: 'Abschluss der ISO-27001-/NIS2-Auditpunkte und Veröffentlichung LAN-Leitfaden v2.4',
      es: 'Cierre de hallazgos ISO 27001/NIS2 y publicación de la Guía LAN v2.4',
      ja: 'ISO 27001・NIS2監査指摘の完了およびLAN標準ガイドv2.4公開',
    },
    membersCount: 3,
    slaHealthPct: 100,
    completedTasks: 9,
    totalTasks: 10,
  },
];

export const TOOLS_ENVIRONMENT_CATALOG: ToolEnvironmentEntry[] = [
  {
    id: 'TOOL-01',
    name: 'Palo Alto Networks (PAN-OS / Panorama)',
    domain: 'firewall',
    proficiency: 'expert',
    operationalRole: {
      fr: 'Pare-feu périmétrique NGFW, filtrage applicatif App-ID, IPS et déchiffrement TLS',
      en: 'Perimeter NGFW filtering, App-ID inspection, IPS, and TLS decryption',
      de: 'Perimeter-NGFW-Filterung, App-ID-Prüfung, IPS und TLS-Entschlüsselung',
      es: 'Cortafuegos NGFW perimetral, inspección App-ID, IPS y descifrado TLS',
      ja: '境界NGFWフィルタリング、App-ID検査、IPS、TLS復号検査',
    },
    environmentScope: {
      fr: 'Datacenters principaux, DMZ Internet & interconnexions partenaires',
      en: 'Primary datacenters, Internet DMZ & partner interconnects',
      de: 'Hauptrechenzentren, Internet-DMZ & Partneranbindungen',
      es: 'Centros de datos principales, DMZ Internet e interconexiones',
      ja: '主要データセンター、インターネットDMZ、外部パートナー接続',
    },
  },
  {
    id: 'TOOL-02',
    name: 'Fortinet (FortiGate / FortiManager)',
    domain: 'firewall',
    proficiency: 'expert',
    operationalRole: {
      fr: 'Segmentation interne, SD-WAN sécurisé, VPN IPsec et gestion centralisée multi-VDOM',
      en: 'Internal segmentation, secure SD-WAN, IPsec VPN, and multi-VDOM orchestration',
      de: 'Interne Segmentierung, sicheres SD-WAN, IPsec-VPN & Multi-VDOM-Verwaltung',
      es: 'Segmentación interna, SD-WAN segura, VPN IPsec y gestión multi-VDOM',
      ja: '内部セグメンテーション、セキュアSD-WAN、IPsec VPN、マルチVDOM統合管理',
    },
    environmentScope: {
      fr: 'Sites distants, zones internes et passerelles cloud hybrides',
      en: 'Branch sites, internal zones, and hybrid cloud gateways',
      de: 'Außenstandorte, interne Zonen und Hybrid-Cloud-Gateways',
      es: 'Sedes remotas, zonas internas y pasarelas de nube híbrida',
      ja: '拠点環境、内部ゾーン、ハイブリッドクラウドゲートウェイ',
    },
  },
  {
    id: 'TOOL-03',
    name: 'Check Point (Quantum / SmartConsole)',
    domain: 'firewall',
    proficiency: 'expert',
    operationalRole: {
      fr: 'Filtrage cœur de réseau, gestion multi-domaines MDS et prévention de menaces',
      en: 'Core network filtering, Multi-Domain Security Management, and threat prevention',
      de: 'Kernnetz-Filterung, Multi-Domain-Management und Bedrohungsabwehr',
      es: 'Filtrado de núcleo de red, gestión multidominio y prevención de amenazas',
      ja: 'コアネットワーク制御、マルチドメイン管理、脅威防御',
    },
    environmentScope: {
      fr: 'Zones financières réglementées et filtrage inter-environnements',
      en: 'Regulated financial zones and inter-environment boundary enforcement',
      de: 'Regulierte Finanzzonen und Zonenübergänge',
      es: 'Zonas financieras reguladas y fronteras entre entornos',
      ja: '規制対象金融ゾーンおよび環境間境界制御',
    },
  },
  {
    id: 'TOOL-04',
    name: 'F5 BIG-IP (LTM / AWAF / APM / DNS)',
    domain: 'load_balancing',
    proficiency: 'expert',
    operationalRole: {
      fr: 'Répartition de charge applicative, WAF, déchargement TLS 1.3 et scripts iRules',
      en: 'Application load balancing, WAF enforcement, TLS 1.3 offload, and iRules',
      de: 'Anwendungs-Lastverteilung, WAF-Schutz, TLS-1.3-Offload und iRules',
      es: 'Balanceo de carga aplicativo, WAF, descarga TLS 1.3 e iRules',
      ja: 'アプリケーション負荷分散、WAF防御、TLS 1.3終端、iRules制御',
    },
    environmentScope: {
      fr: 'Portails critiques exposés, API externes et clusters haute disponibilité',
      en: 'Mission-critical portals, external APIs, and active-standby clusters',
      de: 'Kritische Portale, externe APIs und Hochverfügbarkeits-Cluster',
      es: 'Portales críticos, APIs externas y clústeres de alta disponibilidad',
      ja: '重要公開ポータル、外部API、高可用クラスタ',
    },
  },
  {
    id: 'TOOL-05',
    name: 'Cisco Catalyst & Nexus (Switching, OSPF, BGP)',
    domain: 'datacenter_lan',
    proficiency: 'practitioner',
    operationalRole: {
      fr: 'Commutation cœur datacenter, routage dynamique OSPF/BGP et politiques ACL/CoPP',
      en: 'Datacenter core switching, dynamic OSPF/BGP routing, and ACL/CoPP hardening',
      de: 'Rechenzentrums-Core-Switching, OSPF/BGP-Routing und ACL/CoPP-Härtung',
      es: 'Conmutación núcleo datacenter, enrutamiento OSPF/BGP y endurecimiento ACL/CoPP',
      ja: 'データセンターコアスイッチング、OSPF/BGP動的経路制御、ACL/CoPP強化',
    },
    environmentScope: {
      fr: 'Infrastructures LAN datacenter de production et interconnexions WAN',
      en: 'Production datacenter LAN infrastructures and WAN edge peering',
      de: 'Produktive Rechenzentrums-LANs und WAN-Übergänge',
      es: 'Infraestructuras LAN de producción e interconexiones WAN',
      ja: '本番データセンターLAN基盤およびWANエッジ接続',
    },
  },
  {
    id: 'TOOL-06',
    name: 'Arista EOS & VXLAN / EVPN Fabric',
    domain: 'datacenter_lan',
    proficiency: 'foundation',
    operationalRole: {
      fr: 'Architecture Spine-Leaf Arista, notions VXLAN/EVPN et cloisonnement VRF/VNI',
      en: 'Arista Spine-Leaf switching, VXLAN/EVPN overlay concepts, and VRF/VNI isolation',
      de: 'Arista-Spine-Leaf-Betrieb, VXLAN/EVPN-Konzepte und VRF/VNI-Segmentierung',
      es: 'Conmutación Spine-Leaf Arista, nociones VXLAN/EVPN y segmentación VRF/VNI',
      ja: 'Arista Spine-Leaf運用、VXLAN/EVPN基礎設計、VRF/VNI分離',
    },
    environmentScope: {
      fr: 'Nouveaux pods datacenter virtualisés et zones cloud privé',
      en: 'Modernized virtualized datacenter pods and private cloud fabrics',
      de: 'Modernisierte Rechenzentrums-Pods und Private-Cloud-Fabrics',
      es: 'Nuevos pods de centro de datos virtualizados y nube privada',
      ja: '仮想化データセンターポッドおよびプライベートクラウド基盤',
    },
  },
  {
    id: 'TOOL-07',
    name: 'SIEM / PAM / Ticketing & Référentiels PSSI',
    domain: 'governance_ops',
    proficiency: 'expert',
    operationalRole: {
      fr: 'Supervision sécurité, gestion des référentiels produits, reporting et preuves d’audit',
      en: 'Security monitoring, product baseline repositories, reporting, and audit evidence',
      de: 'Sicherheitsüberwachung, Produkt-Referenzkataloge, Berichtswesen & Auditnachweise',
      es: 'Supervisión de seguridad, repositorios de referencia, informes y evidencias',
      ja: 'セキュリティ監視、製品リファレンス管理、レポーティング、監査証跡管理',
    },
    environmentScope: {
      fr: 'Transverse SOC, MCO, conformité ISO 27001 / NIST CSF / EBIOS-RM / NIS2',
      en: 'Cross-functional SOC, MCO, ISO 27001 / NIST CSF / EBIOS-RM / NIS2 governance',
      de: 'Übergreifend für SOC, Betrieb und ISO-27001-/NIST-CSF-/EBIOS-RM-/NIS2-Governance',
      es: 'Transversal a SOC, MCO y cumplimiento ISO 27001 / NIST CSF / EBIOS-RM / NIS2',
      ja: 'SOC・保守運用・ISO 27001/NIST CSF/EBIOS-RM/NIS2統制全般',
    },
  },
];
