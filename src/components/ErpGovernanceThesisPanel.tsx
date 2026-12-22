import React, { useState, useEffect, useMemo } from 'react';
import {
  Database,
  Landmark,
  FileCheck2,
  BookOpen,
  Download,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
  ShieldCheck,
  Building2,
  Scale,
  FileSpreadsheet,
  Save,
  Copy,
  Check,
  Languages,
  Briefcase,
  Gavel,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { RedPurpleBlueLegalBilling } from './RedPurpleBlueLegalBilling';
import { MissedSecurityAndFinancePanel } from './MissedSecurityAndFinancePanel';
import { SecurityClearanceAndLegalExportPanel } from './SecurityClearanceAndLegalExportPanel';
import { useI18n } from '../i18n/translations';

interface CorporateGovernanceProfile {
  legalForm: 'SASU' | 'SAS';
  companyName: string;
  shareCapitalEur: string;
  siren: string;
  siret: string;
  rcsCity: string;
  apeCode: string;
  vatNumber: string;
  registeredAddress: string;
  presidentName: string;
  fiscalYearEnd: string;
  capitalDepositBank: string;
  statutesSignedDate: string;
  expertComptableFirm: string;
  expertComptableOecNumber: string;
  oecEngagementLetterSigned: boolean;
  oecValidated: boolean;
  cacFirm: string;
  cacCnccNumber: string;
  cacAppointmentMode: 'NOT_REQUIRED_UNDER_THRESHOLDS' | 'VOLUNTARY_3Y_PE' | 'MANDATORY_6Y';
  cacValidated: boolean;
  annualRevenueEur: number;
  balanceSheetTotalEur: number;
  headcount: number;
  updatedAtUtc: string | null;
}

interface GovernanceAuditResult {
  statutesComplete: boolean;
  missingStatutoryFields: string[];
  sirenLuhnValid: boolean;
  oecReady: boolean;
  cacLegallyMandatory: boolean;
  exceededThresholdsCount: number;
  cacReady: boolean;
  paymentRailsAudit: {
    railsDefinedInCode: number;
    liveProductionRailsCount: number;
    stripeLiveConfigured: boolean;
    chorusProPisteConfigured: boolean;
    sepaPspConfigured: boolean;
  };
}

interface ErpSolutionSpec {
  id: 'dolibarr' | 'odoo_ce' | 'erpnext' | 'tryton' | 'ofbiz' | 'akaunting';
  name: string;
  license: string;
  language: string;
  pcgFrance: string;
  fecNative: string;
  facturXChorus: string;
  strengthForSas: string;
  protocol: string;
  envVarKey: string;
  recommendedFor: string;
}

interface ErpSyncTestResponse {
  testedAtUtc: string;
  mode: 'LIVE_READY' | 'DRY_RUN_SCHEMA_VERIFIED';
  envConfigured: boolean;
  endpointUrlProvided: string | null;
  recordsMapped: number;
  doubleEntryBalanced: boolean;
  debitTotalEur: number;
  creditTotalEur: number;
  fecSampleTsv: string;
  notice: string;
}

const OPEN_SOURCE_ERP_CATALOG: ErpSolutionSpec[] = [
  {
    id: 'dolibarr',
    name: 'Dolibarr ERP & CRM',
    license: 'GPLv3',
    language: 'PHP / PostgreSQL-MariaDB',
    pcgFrance: 'PCG 2025 natif (Plan Comptable Général)',
    fecNative: 'Natif (Art. L.47 A-I LPF)',
    facturXChorus: 'Modules Factur-X EN 16931 + Chorus Pro',
    strengthForSas: 'Déploiement rapide pour SASU/SAS française, gestion devis/factures/TVA/FEC sans licence propriétaire.',
    protocol: 'REST API v1 (/api/index.php/invoices)',
    envVarKey: 'DOLIBARR_API_KEY',
    recommendedFor: 'SASU / SAS Amorçage & PME France',
  },
  {
    id: 'odoo_ce',
    name: 'Odoo Community Edition + OCA',
    license: 'LGPL-3.0',
    language: 'Python / PostgreSQL',
    pcgFrance: 'Module l10n_fr + OCA account-financial-reporting',
    fecNative: 'Natif (l10n_fr_fec + l10n_fr_pos_cert NF525)',
    facturXChorus: 'OCA account_invoice_facturx + PDP/PPF',
    strengthForSas: 'Écosystème modulaire très riche (CRM, abonnements, comptabilité analytique, stock, paie via connecteur).',
    protocol: 'JSON-RPC 2.0 / XML-RPC',
    envVarKey: 'ODOO_API_KEY',
    recommendedFor: 'SAS en croissance multi-entités EU',
  },
  {
    id: 'tryton',
    name: 'Tryton ERP',
    license: 'GPLv3',
    language: 'Python / PostgreSQL',
    pcgFrance: 'Module officiel account_fr (PCG)',
    fecNative: 'Natif (account_fr_fec)',
    facturXChorus: 'Module officiel account_fr_chorus + Edocument UBL',
    strengthForSas: 'Rigueur comptable et intégrité transactionnelle ACID très appréciées des commissaires aux comptes.',
    protocol: 'JSON-RPC / Trytond',
    envVarKey: 'TRYTON_API_TOKEN',
    recommendedFor: 'Comptabilité auditée & marchés publics B2G',
  },
  {
    id: 'erpnext',
    name: 'ERPNext (Frappe)',
    license: 'GPLv3',
    language: 'Python / MariaDB-PostgreSQL',
    pcgFrance: 'Plan comptable français configurable + app FEC',
    fecNative: 'Via module communautaire FR-FEC',
    facturXChorus: 'Connecteur API Factur-X / PISTE requis',
    strengthForSas: '100 % open source sans version "Enterprise" bridée ; excellent pour multi-devises EUR/USD/CHF/GBP et projets.',
    protocol: 'Frappe REST API (/api/resource/Sales Invoice)',
    envVarKey: 'ERPNEXT_API_KEY',
    recommendedFor: 'Scale-up internationale & MSSP multi-devises',
  },
  {
    id: 'ofbiz',
    name: 'Apache OFBiz',
    license: 'Apache-2.0',
    language: 'Java / PostgreSQL',
    pcgFrance: 'Plan de comptes à paramétrer (PCG)',
    fecNative: 'Adaptateur d’export FEC à développer',
    facturXChorus: 'Adaptateur XML EN 16931 requis',
    strengthForSas: 'Licence Apache-2.0 permissive sans copyleft fort ; adapté aux grands comptes Java/JVM.',
    protocol: 'REST / SOAP Accounting Engine',
    envVarKey: 'OFBIZ_API_TOKEN',
    recommendedFor: 'Intégration SI défense / grands opérateurs',
  },
  {
    id: 'akaunting',
    name: 'Akaunting',
    license: 'GPLv3',
    language: 'PHP Laravel / PostgreSQL',
    pcgFrance: 'Comptabilité simplifiée (trésorerie)',
    fecNative: 'Non natif (export CSV à retraiter par OEC)',
    facturXChorus: 'Non natif',
    strengthForSas: 'Interface légère pour suivi de trésorerie pré-revenu, mais insuffisant seul pour un audit CAC complet.',
    protocol: 'REST API v3 (/api/documents)',
    envVarKey: 'AKAUNTING_API_TOKEN',
    recommendedFor: 'Suivi trésorerie pré-seed uniquement',
  },
];

interface PaymentRailAuditItem {
  id: string;
  label: string;
  sector: string;
  regulator: string;
  courDesComptesRole: string;
  codeStatus: 'IMPLEMENTED_IN_APP';
  productionRequirement: string;
  envCheckKey: 'stripeLiveConfigured' | 'chorusProPisteConfigured' | 'sepaPspConfigured' | 'bankIban';
}

const PAYMENT_RAILS_AUDIT: PaymentRailAuditItem[] = [
  {
    id: 'CHORUS_PRO_MANDAT',
    label: 'Chorus Pro / Mandat Administratif (B2G)',
    sector: 'État, Ministères, Collectivités, Hôpitaux, Opérateurs Publics',
    regulator: 'DGFiP / AIFE (Ordonnance n° 2014-697 & Code de la commande publique)',
    courDesComptesRole: 'Contrôle a posteriori de la régularité de la dépense publique (Décret GBCP 2012-1246) — la Cour des comptes n’agrée pas les prestataires privés.',
    codeStatus: 'IMPLEMENTED_IN_APP',
    productionRequirement: 'Compte Chorus Pro actif (SIRET SAS/SASU) + identifiants API PISTE (AIFE) + factures Factur-X EN 16931.',
    envCheckKey: 'chorusProPisteConfigured',
  },
  {
    id: 'SEPA_INSTANT',
    label: 'Virement SEPA & SEPA Instant (SCT / SCT Inst ISO 20022)',
    sector: 'Entreprises EU, Banques, OIV / OSE',
    regulator: 'EPC (European Payments Council) & ACPR / Banque de France (Règlement UE 2024/886)',
    courDesComptesRole: 'Mode de règlement de droit commun pour les comptes bancaires professionnels de SAS/SASU et le Trésor public.',
    codeStatus: 'IMPLEMENTED_IN_APP',
    productionRequirement: 'Compte bancaire professionnel FR/EU (IBAN définitif post-Kbis) + réconciliation camt.053/054 vers l’ERP.',
    envCheckKey: 'sepaPspConfigured',
  },
  {
    id: 'SEPA_B2B_DD',
    label: 'Prélèvement SEPA B2B (SDD B2B · Mandat RUM)',
    sector: 'Abonnements récurrents B2B (SaaS / SOC)',
    regulator: 'EPC & ACPR (Mandat inter-entreprises irrévocable après débit)',
    courDesComptesRole: 'Hors périmètre Cour des comptes (flux B2B privé) ; contrôlé par l’Expert-Comptable et le CAC en lettrage 411/512.',
    codeStatus: 'IMPLEMENTED_IN_APP',
    productionRequirement: 'Identifiant Créancier SEPA (ICS) délivré par la Banque de France via votre banque + PSP agréé ACPR (ex. GoCardless, SlimPay, Stripe SEPA).',
    envCheckKey: 'sepaPspConfigured',
  },
  {
    id: 'CARD_TOKENIZED',
    label: 'Carte Bancaire Tokenisée (CB / Visa / Mastercard · 3DS2)',
    sector: 'Souscriptions PME & pilotes rapides',
    regulator: 'ACPR (DSP2 / SCA) · GIE Cartes Bancaires · PCI SSC (PCI-DSS v4.0.1 SAQ-A)',
    courDesComptesRole: 'Pour les paiements d’administrations publiques par carte d’achat ou usagers publics, la DGFiP impose PayFiP/TIPI — pas une passerelle privée non conventionnée.',
    codeStatus: 'IMPLEMENTED_IN_APP',
    productionRequirement: 'Contrat VAD + PSP agréé ACPR/EU (Stripe Europe, PayZen/Lyra, Monetico, Adyen) + clé serveur STRIPE_SECRET_KEY + webhooks signés.',
    envCheckKey: 'stripeLiveConfigured',
  },
  {
    id: 'SWIFT_WIRE',
    label: 'Virement SWIFT International (ISO 20022 / Net-30)',
    sector: 'Clients hors zone SEPA (US, UK, Suisse, Japon, Caraïbes)',
    regulator: 'SWIFT / ACPR / Tracfin (LCB-FT — Art. L.561-1 CMF)',
    courDesComptesRole: 'Soumis aux obligations KYC/KYB, sanctions internationales et contrôle export biens à double usage (cryptographie PQC).',
    codeStatus: 'IMPLEMENTED_IN_APP',
    productionRequirement: 'Compte multi-devises pro + procédure LCB-FT / filtrage sanctions gel des avoirs (DG Trésor).',
    envCheckKey: 'bankIban',
  },
];

interface ThesisChapter {
  id: string;
  number: string;
  title: string;
  subtitle: string;
  sections: { heading: string; body: string[]; table?: { headers: string[]; rows: string[][] } }[];
}

const THESIS_CHAPTERS: ThesisChapter[] = [
  {
    id: 'ch0',
    number: '00',
    title: 'Résumé Exécutif & Problématique de Recherche',
    subtitle: 'Alignement entre plateforme SaaS souveraine de cybersécurité, ERP open source, rails de paiement régulés et gouvernance SAS/SASU en droit français',
    sections: [
      {
        heading: '0.1 Objet du mémoire technique et juridique',
        body: [
          'La commercialisation d’une plateforme de cybersécurité souveraine (EDR/XDR, cryptographie post-quantique NIST FIPS 203/204/205, conformité DORA/NIS2) en France et dans l’Union européenne ne repose pas uniquement sur l’excellence technologique. Elle exige un socle comptable, financier, fiscal et statutaire irréprochable, opposable à l’administration fiscale (DGFiP), aux autorités de supervision bancaire (ACPR), aux juridictions financières (Cour des comptes lors de marchés publics) et aux investisseurs institutionnels.',
          'Cette documentation adopte volontairement une approche académique et sans complaisance : elle formalise les exigences fonctionnelles et réglementaires, audite l’état réel du code applicatif actuel, distingue clairement ce qui est implémenté de ce qui reste en mode prototype (pré-seed), et dresse l’inventaire exhaustif de ce qui manque avant toute facturation commerciale réelle.',
        ],
      },
      {
        heading: '0.2 Constat d’audit initial (État réel vérifié dans l’application)',
        body: [
          '1. Moyens de paiement : L’application dispose désormais de 5 rails architecturés dans le backend (/api/payments/create-checkout) : Chorus Pro / Mandat Administratif, SEPA Instant, SEPA B2B, Carte tokenisée (PCI-DSS SAQ-A) et SWIFT Wire. Toutefois, AUCUNE clé de PSP agréé ACPR en production (Stripe, Lyra/PayZen, Monetico, Swan) ni aucun identifiant PISTE/Chorus Pro n’est actuellement configuré sur le serveur. L’encaissement réel n’est donc pas encore opérationnel.',
          '2. Cour des comptes : Clarification juridique indispensable — la Cour des comptes est une juridiction financière indépendante qui contrôle la régularité des comptes publics (Décret GBCP n° 2012-1246). Elle ne délivre pas de « certification » de passerelles de paiement privées. Les autorités compétentes sont l’ACPR / Banque de France (agrément PSP, DSP2), la DGFiP / AIFE (Chorus Pro B2G, PayFiP, réforme Factur-X / PDP) et le PCI SSC (PCI-DSS v4.0.1).',
          '3. Statuts SAS / SASU & Validation OEC / CAC : À l’issue de la vérification du code existant, AUCUNE mention légale statutaire de votre SAS ou SASU (dénomination sociale, SIREN/SIRET, capital social, RCS, TVA intracommunautaire, siège social, Président) n’était renseignée, et aucune lettre de mission d’Expert-Comptable (OEC) ni mandat de Commissaire aux Comptes (CAC / CNCC) n’était attaché. Un registre interactif de saisie et de contrôle de complétude vient d’être intégré ci-contre.',
        ],
      },
    ],
  },
  {
    id: 'ch1',
    number: '01',
    title: 'Architecture & Intégration des ERP Open Source',
    subtitle: 'Comparatif scientifique (Dolibarr, Odoo CE + OCA, Tryton, ERPNext, OFBiz) et exigences fiscales françaises (PCG 2025, FEC, Factur-X)',
    sections: [
      {
        heading: '1.1 Critères de sélection d’un ERP Open Source pour une SAS/SASU cyber souveraine',
        body: [
          'Contrairement aux progiciels propriétaires opaques (SAP, NetSuite, Oracle) qui génèrent une dépendance extraterritoriale (CLOUD Act) et des coûts fixes incompatibles avec un amorçage, un ERP open source hébergé en UE (SecNumCloud ou cloud souverain France/Allemagne) garantit la réversibilité des données financières, la souveraineté cryptographique et l’auditabilité du code comptable.',
          'Six critères impératifs gouvernent le choix : (1) conformité native au Plan Comptable Général français (PCG 2025 — Règlement ANC n° 2022-06), (2) génération d’un Fichier des Écritures Comptables (FEC) strictement conforme aux 18 colonnes de l’article L.47 A-I du Livre des Procédures Fiscales (LPF), (3) inaltérabilité et piste d’audit fiable (PAF — art. 289 VII CGI), (4) support natif de la facturation électronique structurée Factur-X (norme européenne EN 16931) via une Plateforme de Dématérialisation Partenaire (PDP) immatriculée DGFiP, (5) gestion de la TVA multi-taux et autoliquidation intracommunautaire (art. 283-2 CGI), et (6) API REST/JSON-RPC sécurisée pour synchronisation automatisée des abonnements.',
        ],
        table: {
          headers: ['ERP Open Source', 'Licence', 'PCG / FEC FR', 'Factur-X / Chorus', 'Verdict SAS/SASU'],
          rows: [
            ['Dolibarr ERP/CRM', 'GPLv3', 'Natif (18 col. LPF)', 'Modules dédiés FR', 'Recommandé en Phase 1 (SASU / pré-seed)'],
            ['Odoo CE + OCA', 'LGPL-3.0', 'l10n_fr_fec + OCA', 'OCA Factur-X + PDP', 'Recommandé en Phase 2 (scale-up multi-pays)'],
            ['Tryton ERP', 'GPLv3', 'Natif (account_fr)', 'account_fr_chorus natif', 'Optimal pour audit CAC strict & B2G'],
            ['ERPNext (Frappe)', 'GPLv3', 'Via module FR-FEC', 'Connecteur API requis', 'Solide en multi-devises / MSSP international'],
            ['Apache OFBiz', 'Apache-2.0', 'Développement requis', 'Développement requis', 'Réservé aux intégrations Java grands comptes'],
          ],
        },
      },
      {
        heading: '1.2 Exigences techniques d’interfaçage (Piste d’Audit Fiable & Lettrage)',
        body: [
          'La synchronisation entre la plateforme SaaS (commandes/abonnements) et l’ERP open source doit respecter la séparation stricte des responsabilités : la plateforme SaaS ne doit jamais modifier ni supprimer une écriture comptable validée. Chaque facture émise reçoit une numérotation chronologique continue sans rupture (art. 242 nonies A annexe II CGI), est scellée cryptographiquement, puis poussée vers le journal des ventes (VT — comptes 411 Clients, 706 Prestations de services, 445710 TVA collectée).',
          'Le lettrage bancaire (compte 512 Banque) s’effectue exclusivement sur la base des relevés bancaires normalisés ISO 20022 (camt.053 / camt.054) ou des webhooks de règlement du PSP agréé, permettant à l’Expert-Comptable et au CAC de réconcilier 100 % des flux.',
        ],
      },
    ],
  },
  {
    id: 'ch2',
    number: '02',
    title: 'Moyens de Paiement, Cour des Comptes, ACPR & DGFiP',
    subtitle: 'Clarification institutionnelle et architecture de paiement multi-rails (B2B privé et B2G secteur public)',
    sections: [
      {
        heading: '2.1 Clarifier le rôle exact de la Cour des comptes vs les régulateurs de paiement',
        body: [
          'Une confusion fréquente consiste à demander une « validation des moyens de paiement par la Cour des comptes ». En droit public français (Code des juridictions financières, Décret GBCP n° 2012-1246), la Cour des comptes juge les comptes des comptables publics et audite la régularité, l’efficience et la sincérité de la gestion publique. Elle n’émet ni agrément bancaire ni label pour les prestataires de paiement privés.',
          'Pour être juridiquement inattaquable lors d’un contrôle de la Cour des comptes (si vous vendez à un ministère, une collectivité, un hôpital ou un opérateur public), vos flux de facturation et de paiement doivent respecter trois piliers distincts : (a) l’ACPR / Banque de France (tout prestataire encaissant pour compte de tiers doit être établissement de paiement ou de monnaie électronique agréé DSP2 avec authentification forte SCA), (b) la DGFiP / AIFE (dépôt obligatoire des factures B2G sur le portail Chorus Pro avec SIRET, code service et numéro d’engagement juridique ; et pour les régies publiques, usage exclusif de PayFiP), et (c) le standard PCI-DSS v4.0.1 SAQ-A garantissant qu’aucun numéro de carte bancaire (PAN) ne transite par vos serveurs.',
        ],
      },
      {
        heading: '2.2 Architecture multi-rails recommandée (minimum 3 rails en production)',
        body: [
          'Pour ne jamais bloquer une vente critique (PME, banque DORA ou ministère), il est recommandé de maintenir au moins trois rails réellement raccordés en production : (1) Virement SEPA / SEPA Instant ISO 20022 vers votre IBAN professionnel français (zéro commission proportionnelle, idéal pour contrats > 10 k€), (2) Chorus Pro / Mandat administratif (obligatoire pour 100 % des acheteurs publics français), et (3) Carte bancaire tokenisée + Prélèvement SEPA B2B via un PSP européen agréé ACPR (ex. Stripe Technology Europe, Lyra/PayZen, Monetico ou Adyen).',
        ],
      },
    ],
  },
  {
    id: 'ch3',
    number: '03',
    title: 'Statuts SAS / SASU, Expert-Comptable (OEC) & Commissaire aux Comptes (CAC)',
    subtitle: 'Cadre du Code de commerce, mentions obligatoires, seuils du Décret n° 2024-152 et gouvernance de confiance',
    sections: [
      {
        heading: '3.1 Différences structurantes SASU vs SAS et clauses statutaires critiques',
        body: [
          'La SASU (Société par Actions Simplifiée Unipersonnelle — art. L.227-1 et s. Code de commerce) convient à un fondateur unique qui souhaite une liberté statutaire maximale, une responsabilité limitée aux apports et le statut d’assimilé salarié (Président). Dès l’entrée d’un cofondateur, d’un associé stratégique ou d’un investisseur (Seed/Série A), la société bascule automatiquement en SAS pluripersonnelle sans changement de personnalité morale, à condition que les statuts aient anticipé les clauses d’agrément, de préemption, de gouvernance (Comité stratégique) et d’émission de BSPCE.',
          'Toute interface commerciale, facture, CGV ou site web d’une SAS/SASU doit obligatoirement afficher les mentions de l’art. R.123-237 et R.123-238 du Code de commerce : dénomination sociale, forme juridique (« SAS » ou « SASU »), montant du capital social, adresse du siège social, numéro unique d’identification SIREN suivi de la mention « RCS » et de la ville du greffe, ainsi que le numéro de TVA intracommunautaire.',
        ],
      },
      {
        heading: '3.2 Rôle légal distinct : Expert-Comptable (OEC) vs Commissaire aux Comptes (CAC)',
        body: [
          'L’Expert-Comptable (inscrit à l’Ordre des Experts-Comptables — OEC, Ordonnance de 1945) accompagne la société en tant que conseil : il tient ou révise la comptabilité, établit les comptes annuels (bilan, compte de résultat, annexe), sécurise les déclarations fiscales (TVA, IS, liasses 2065/2050, CIR/CII pour votre R&D cybersécurité/PQC) et valide la conformité du FEC. Il signe une lettre de mission encadrée par le code de déontologie OEC.',
          'Le Commissaire aux Comptes (inscrit à la Compagnie Nationale des Commissaires aux Comptes — CNCC, supervisé par la H2A) est un auditeur légal strictement indépendant (il ne peut jamais être votre expert-comptable — incompatibilité légale art. L.821-27 C. com.). Il certifie la régularité, la sincérité et l’image fidèle des comptes annuels. Depuis le Décret n° 2024-152 du 28 février 2024, sa nomination devient légalement obligatoire en SAS/SASU dès dépassement de 2 des 3 seuils suivants à la clôture : Total bilan > 5 000 000 €, Chiffre d’affaires HT > 10 000 000 €, Effectif moyen > 50 salariés (ou en cas de contrôle de/par un groupe dépassant les seuils). Toutefois, pour vendre à des banques soumises à DORA ou lever des fonds souverains, une nomination volontaire en mission « Audit Légal PE » (3 exercices) constitue un fort accélérateur de confiance.',
        ],
      },
    ],
  },
  {
    id: 'ch4',
    number: '04',
    title: 'Analyse Critique et Sans Concession : Ce Qui Manque Actuellement',
    subtitle: 'Inventaire exhaustif des lacunes juridiques, financières, comptables, techniques et réglementaires à lever avant mise en production commerciale',
    sections: [
      {
        heading: '4.1 Lacunes Juridiques, Corporates & Statutaires (Bloquantes pour facturer)',
        body: [
          '1. Immatriculation réelle et Kbis non renseignés dans l’application : aucune entité SAS/SASU réelle (SIREN, SIRET, capital social, RCS, TVA intracommunautaire, siège social) n’est enregistrée tant que vous ne complétez pas le registre statutaire.',
          '2. Statuts & Pacte d’associés non rédigés/revus par un avocat d’affaires : un modèle générique ne couvre pas la propriété intellectuelle (cession de droits d’auteur sur le code source au profit de la SAS/SASU), les BSPCE, la clause de non-concurrence ni les règles d’exportation cryptographique.',
          '3. Mentions légales LCEN (Loi n° 2004-575) & RGPD / DPA (Art. 28 RGPD) incomplètes : il manque une Politique de Confidentialité complète, un Registre des Traitements (Art. 30 RGPD), un Accord de Traitement de Données (DPA) signé pour les clients B2B, et la désignation formelle d’un DPO ou référent CNIL.',
          '4. Assurance Responsabilité Civile Professionnelle (RC Pro) & RC Cyber : aucune police d’assurance professionnelle (indispensable pour tout contrat bancaire, aéronautique, maritime ou DORA, généralement exigée entre 2 M€ et 10 M€ de plafond) n’est encore souscrite ni référencée.',
        ],
      },
      {
        heading: '4.2 Lacunes Comptables, Bancaires & Paiements (Bloquantes pour encaisser)',
        body: [
          '5. Aucun PSP agréé ACPR connecté en production : la variable serveur STRIPE_SECRET_KEY (ou Lyra/PayZen/Monetico) et les webhooks cryptographiquement signés (HMAC) avec gestion d’idempotence, remboursements, avoirs (credit notes) et litiges/chargebacks ne sont pas encore raccordés.',
          '6. Aucune connexion API PISTE / Chorus Pro ni PDP immatriculée DGFiP : l’application génère des reçus JSON de démonstration mais ne produit pas encore de véritable fichier hybride Factur-X PDF/A-3 embarquant le XML EN 16931 signé électroniquement (cachet serveur RGS**/eIDAS) requis par la réforme française de facturation électronique obligatoire (2026–2027).',
          '7. Absence de moteur fiscal TVA complet : le calcul actuel est HT sans gestion dynamique de la TVA française (20 %), des exonérations intracommunautaires avec vérification VIES du numéro de TVA client, ni des mentions obligatoires de facture (art. L.441-9 C. com. : pénalités de retard, indemnité forfaitaire de recouvrement de 40 €, escompte).',
          '8. Persistance comptable en mémoire vive : le grand livre des factures dans server.ts (enterpriseInvoiceLedger) est stocké en mémoire RAM et non dans une base relationnelle ACID immuable (PostgreSQL / ERP Dolibarr-Tryton-Odoo) avec journal d’audit chaîné et archivage légal à valeur probante pendant 10 ans (art. L.123-22 C. com.).',
        ],
      },
      {
        heading: '4.3 Lacunes Techniques, Souveraineté & Conformité Cyber (Pour clients DORA / NIS2 / Défense)',
        body: [
          '9. Contrôle d’exportation cryptographique (ANSSI & Règlement UE 2021/821 Biens à Double Usage) : l’intégration d’algorithmes post-quantiques (ML-KEM-768, ML-DSA-65) impose en France une déclaration ou demande d’autorisation préalable auprès de l’ANSSI (Bureau des contrôles réglementaires) avant fourniture ou exportation.',
          '10. Hébergement SecNumCloud / Souveraineté effective : l’application doit être déployée sur un hébergeur qualifié SecNumCloud (ex. Outscale 3DS, OVHcloud SecNumCloud, Cloud Temple) avec HSM physique FIPS 140-3 niveau 3 / Critères Communs EAL4+ pour la garde des clés privées PQC.',
          '11. Audits indépendants & Certifications : il manque un rapport de test d’intrusion (Pentest PASSI qualifié ANSSI), un audit de code source, une matrice SBOM signée (CycloneDX/SPDX) et une trajectoire ISO/IEC 27001 + SOC 2 Type II pour passer les comités achats des grands comptes.',
          '12. Validation humaine OEC & CAC : aucune application ne peut se substituer à la signature réelle d’un Expert-Comptable inscrit à l’OEC (attestation de présentation des comptes, contrôle FEC, dossier CIR/JEI) ni, le cas échéant, au rapport légal d’un Commissaire aux Comptes inscrit à la CNCC.',
        ],
      },
    ],
  },
  {
    id: 'ch5',
    number: '05',
    title: 'Feuille de Route de Mise en Conformité & Bibliographie Normative',
    subtitle: 'Plan d’exécution séquencé sur 90 jours et références légales vérifiées',
    sections: [
      {
        heading: '5.1 Plan d’action séquencé (J+0 à J+90)',
        body: [
          'Phase 1 (J+0 à J+30 — Socle Juridique & Bancaire) : Rédaction des statuts SASU/SAS par avocat + clause de cession IP ; dépôt du capital social auprès d’une banque pro FR ; immatriculation Guichet Unique INPI & obtention Kbis/SIREN/SIRET/TVA ; signature lettre de mission Expert-Comptable (OEC) ; souscription RC Pro + RC Cyber.',
          'Phase 2 (J+30 à J+60 — ERP Open Source & Rails de Paiement) : Déploiement d’une instance souveraine Dolibarr ou Tryton/Odoo CE sur PostgreSQL chiffré en France ; raccordement d’un PSP agréé ACPR (Stripe EU ou Lyra/PayZen) + obtention ICS SEPA B2B ; ouverture du compte Chorus Pro (AIFE/PISTE) et choix d’une PDP Factur-X immatriculée DGFiP.',
          'Phase 3 (J+60 à J+90 — Auditabilité, ANSSI & Confiance CAC/CISO) : Déclaration cryptographique ANSSI (double usage) ; tests FEC automatisés (outil officiel Test Compta Demat de la DGFiP) ; migration du ledger de facturation vers base ACID avec archivage 10 ans ; évaluation d’une mission CAC volontaire « Audit Légal PE » (3 exercices) et premier pentest PASSI.',
        ],
      },
      {
        heading: '5.2 Références Légales, Réglementaires et Normatives',
        body: [
          '• Code de commerce : Art. L.227-1 à L.227-20 (SAS/SASU), Art. R.123-237 & R.123-238 (mentions légales obligatoires), Art. L.123-22 (conservation 10 ans), Art. L.441-9 (mentions de facturation), Art. L.821-27 (indépendance CAC).',
          '• Décret n° 2024-152 du 28 février 2024 : Relèvement des seuils d’audit légal des comptes (CAC : 5 M€ bilan / 10 M€ CA HT / 50 salariés).',
          '• Livre des Procédures Fiscales (LPF) : Art. L.47 A-I & Arrêté du 29 juillet 2013 (format normé 18 colonnes du FEC) ; CGI Art. 289 VII (Piste d’Audit Fiable et Factur-X EN 16931).',
          '• Finances Publiques & Paiements : Décret n° 2012-1246 (GBCP), Ordonnance n° 2014-697 (Chorus Pro B2G), Directive (UE) 2015/2366 (DSP2 / ACPR), Règlement (UE) 2024/886 (SEPA Instant), PCI-DSS v4.0.1.',
          '• Cybersécurité & Export : Règlement (UE) 2022/2554 (DORA), Directive (UE) 2022/2555 (NIS2), Règlement (UE) 2021/821 (Biens à double usage & cryptographie ANSSI), NIST FIPS 203/204/205.',
        ],
      },
    ],
  },
];

const LOCAL_STORAGE_KEY = 'aegiscore_sas_governance_profile_v1';

const DEFAULT_PROFILE: CorporateGovernanceProfile = {
  legalForm: 'SASU',
  companyName: '',
  shareCapitalEur: '',
  siren: '',
  siret: '',
  rcsCity: '',
  apeCode: '6201Z',
  vatNumber: '',
  registeredAddress: '',
  presidentName: '',
  fiscalYearEnd: '31/12',
  capitalDepositBank: '',
  statutesSignedDate: '',
  expertComptableFirm: '',
  expertComptableOecNumber: '',
  oecEngagementLetterSigned: false,
  oecValidated: false,
  cacFirm: '',
  cacCnccNumber: '',
  cacAppointmentMode: 'NOT_REQUIRED_UNDER_THRESHOLDS',
  cacValidated: false,
  annualRevenueEur: 0,
  balanceSheetTotalEur: 0,
  headcount: 1,
  updatedAtUtc: null,
};

function buildFullThesisMarkdown(
  profile: CorporateGovernanceProfile,
  audit: GovernanceAuditResult | null
): string {
  const lines: string[] = [
    '# MÉMOIRE / THÈSE DE SPÉCIFICATION ARCHITECTURALE, COMPTABLE ET JURIDIQUE',
    '## Intégration ERP Open Source, Moyens de Paiement Régulés (ACPR / DGFiP / Cour des comptes), Statuts SAS/SASU (OEC & CAC) et Analyse Critique des Manques',
    `Date d'édition : ${new Date().toISOString().slice(0, 10)} | Statut entreprise : ${profile.legalForm} (${profile.companyName || 'NON RENSEIGNÉE — EN COURS DE CONSTITUTION'})`,
    '',
    '---',
    '',
    '## État vérifié du dossier statutaire & paiements au moment de l’export',
    `- Forme juridique sélectionnée : ${profile.legalForm}`,
    `- Dénomination sociale : ${profile.companyName || 'MANQUANT'}`,
    `- SIREN : ${profile.siren || 'MANQUANT'} (${audit?.sirenLuhnValid ? 'Clé Luhn valide' : 'NON VALIDE / MANQUANT'})`,
    `- SIRET : ${profile.siret || 'MANQUANT'}`,
    `- Capital social : ${profile.shareCapitalEur ? `${profile.shareCapitalEur} €` : 'MANQUANT'}`,
    `- RCS : ${profile.rcsCity || 'MANQUANT'} | Code APE/NAF : ${profile.apeCode || 'MANQUANT'}`,
    `- TVA Intracommunautaire : ${profile.vatNumber || 'MANQUANT'}`,
    `- Expert-Comptable (OEC) : ${profile.expertComptableFirm || 'NON RENSEIGNÉ'} (N° OEC : ${profile.expertComptableOecNumber || 'MANQUANT'}) — Validation : ${audit?.oecReady ? 'RENSEIGNÉE' : 'EN ATTENTE'}`,
    `- Commissaire aux Comptes (CAC / CNCC) : ${profile.cacFirm || 'NON DÉSIGNÉ'} — Obligatoire selon Décret 2024-152 : ${audit?.cacLegallyMandatory ? 'OUI (>= 2 seuils dépassés)' : 'NON (< 2 seuils dépassés)'}`,
    `- Rails de paiement implémentés dans le code : ${audit?.paymentRailsAudit.railsDefinedInCode ?? 5} (Chorus Pro B2G, SEPA Instant, SEPA B2B, Carte tokenisée PCI SAQ-A, SWIFT)`,
    `- Rails de paiement connectés en production réelle : ${audit?.paymentRailsAudit.liveProductionRailsCount ?? 0} (clairement identifiés comme manquants tant que les clés PSP ACPR / PISTE ne sont pas provisionnées)`,
    '',
  ];

  THESIS_CHAPTERS.forEach((ch) => {
    lines.push(`## Chapitre ${ch.number} — ${ch.title}`);
    lines.push(`*${ch.subtitle}*`, '');
    ch.sections.forEach((sec) => {
      lines.push(`### ${sec.heading}`, '');
      sec.body.forEach((p) => lines.push(p, ''));
      if (sec.table) {
        lines.push(`| ${sec.table.headers.join(' | ')} |`);
        lines.push(`| ${sec.table.headers.map(() => '---').join(' | ')} |`);
        sec.table.rows.forEach((r) => lines.push(`| ${r.join(' | ')} |`));
        lines.push('');
      }
    });
  });

  return lines.join('\n');
}

export const ErpGovernanceThesisPanel: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [subTab, setSubTab] = useState<
    'erp' | 'payments' | 'statutes' | 'thesis' | 'legal_billing' | 'finance_security' | 'clearance_legal'
  >('clearance_legal');
  const [selectedErpId, setSelectedErpId] = useState<ErpSolutionSpec['id']>('dolibarr');
  const [erpBaseUrl, setErpBaseUrl] = useState<string>('https://erp.votre-domaine-souverain.eu');
  const [erpSyncMode, setErpSyncMode] = useState<'push_invoices_and_fec' | 'bidirectional'>('push_invoices_and_fec');
  const [erpTestResult, setErpTestResult] = useState<ErpSyncTestResponse | null>(null);
  const [isTestingErp, setIsTestingErp] = useState<boolean>(false);
  const [erpError, setErpError] = useState<string | null>(null);

  const [profile, setProfile] = useState<CorporateGovernanceProfile>(() => {
    try {
      const saved = localStorage.getItem(LOCAL_STORAGE_KEY);
      if (saved) return { ...DEFAULT_PROFILE, ...JSON.parse(saved) };
    } catch {
      // Ignore storage read error
    }
    return DEFAULT_PROFILE;
  });
  const [audit, setAudit] = useState<GovernanceAuditResult | null>(null);
  const [isSavingProfile, setIsSavingProfile] = useState<boolean>(false);
  const [profileSavedNotice, setProfileSavedNotice] = useState<string | null>(null);
  const [profileError, setProfileError] = useState<string | null>(null);

  const [activeChapterId, setActiveChapterId] = useState<string>('ch0');
  const [copiedThesis, setCopiedThesis] = useState<boolean>(false);

  useEffect(() => {
    fetch('/api/governance/audit-status')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.audit) setAudit(data.audit);
        if (data?.profile?.updatedAtUtc) {
          setProfile((prev) => (prev.updatedAtUtc ? prev : data.profile));
        }
      })
      .catch(() => {
        // Non-blocking
      });
  }, []);

  const selectedErp = useMemo(
    () => OPEN_SOURCE_ERP_CATALOG.find((e) => e.id === selectedErpId) || OPEN_SOURCE_ERP_CATALOG[0],
    [selectedErpId]
  );

  const handleTestErpSync = async () => {
    setIsTestingErp(true);
    setErpError(null);
    try {
      const res = await fetch('/api/erp/test-sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          connectorId: selectedErpId,
          baseUrl: erpBaseUrl,
          syncMode: erpSyncMode,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErpError(data.error || 'Échec du test de synchronisation ERP.');
      } else {
        setErpTestResult(data);
      }
    } catch {
      setErpError('Erreur réseau lors du test du connecteur ERP.');
    } finally {
      setIsTestingErp(false);
    }
  };

  const handleDownloadFecSample = () => {
    if (!erpTestResult?.fecSampleTsv) return;
    const sirenPrefix = profile.siren.replace(/\s+/g, '') || '000000000';
    const ymd = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    const blob = new Blob([erpTestResult.fecSampleTsv], { type: 'text/tab-separated-values;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${sirenPrefix}FEC${ymd}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSavingProfile(true);
    setProfileError(null);
    setProfileSavedNotice(null);
    try {
      const res = await fetch('/api/governance/corporate-profile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(profile),
      });
      const data = await res.json();
      if (!res.ok) {
        setProfileError(data.error || 'Impossible d’enregistrer le dossier statutaire.');
      } else {
        setProfile(data.profile);
        setAudit(data.audit);
        try {
          localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(data.profile));
        } catch {
          // Ignore quota error
        }
        setProfileSavedNotice(
          data.audit.statutesComplete
            ? 'Dossier statutaire vérifié et enregistré (mentions obligatoires complètes).'
            : `Profil enregistré — ${data.audit.missingStatutoryFields.length} mention(s) légale(s) encore manquante(s).`
        );
      }
    } catch {
      setProfileError('Erreur réseau lors de la vérification du profil SAS/SASU.');
    } finally {
      setIsSavingProfile(false);
    }
  };

  const handleDownloadThesisMarkdown = () => {
    const md = buildFullThesisMarkdown(profile, audit);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `These-ERP-Paiements-SAS-SASU-Audit-Manques-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyThesis = () => {
    navigator.clipboard.writeText(buildFullThesisMarkdown(profile, audit));
    setCopiedThesis(true);
    setTimeout(() => setCopiedThesis(false), 2000);
  };

  const handleDownloadThesisPdf = () => {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const margin = 44;
    let y = 52;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(15);
    doc.text('MEMOIRE DE SPECIFICATION & AUDIT DES LACUNES', margin, y);
    y += 20;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(80, 90, 105);
    doc.text(
      `ERP Open Source · Moyens de Paiement (ACPR / DGFiP / Cour des comptes) · Statuts ${profile.legalForm} (OEC & CAC)`,
      margin,
      y
    );
    y += 14;
    doc.text(
      `Date: ${new Date().toISOString().slice(0, 10)} | Entite: ${profile.companyName || 'Non renseignee'} | SIREN: ${profile.siren || 'Manquant'}`,
      margin,
      y
    );
    y += 18;
    doc.setTextColor(20, 25, 35);

    autoTable(doc, {
      startY: y,
      head: [['Domaine Audite', 'Etat Actuel Verifie', 'Action Requise']],
      body: [
        [
          'ERP Open Source (FEC/PCG)',
          '6 connecteurs catalogues + export FEC 18 colonnes pret (Dry-Run)',
          'Deployer instance souveraine (Dolibarr/Tryton/Odoo CE) + cle API',
        ],
        [
          'Moyens de paiement',
          `5 rails codes (Chorus Pro, SEPA Inst, SEPA B2B, CB SAQ-A, SWIFT) · ${audit?.paymentRailsAudit.liveProductionRailsCount ?? 0} live`,
          'Raccorder PSP agree ACPR + identifiants API PISTE Chorus Pro + IBAN pro',
        ],
        [
          'Statuts SAS / SASU',
          audit?.statutesComplete
            ? `Complets (${profile.legalForm} · SIREN valide)`
            : `Incomplets (${audit?.missingStatutoryFields.length ?? 9} mentions manquantes)`,
          'Finaliser statuts avec avocat, depot capital, immatriculation INPI/Kbis',
        ],
        [
          'Expert-Comptable (OEC) & CAC',
          `OEC: ${audit?.oecReady ? 'Renseigne' : 'Manquant'} | CAC: ${audit?.cacLegallyMandatory ? 'Obligatoire (>=2 seuils)' : 'Sous seuils Decret 2024-152'}`,
          'Signer lettre de mission OEC ; envisager Audit Legal PE (CAC 3 ans)',
        ],
      ],
      styles: { fontSize: 8.5, cellPadding: 5 },
      headStyles: { fillColor: [15, 23, 42], textColor: [241, 245, 249] },
      margin: { left: margin, right: margin },
    });

    y = ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 120) + 22;

    THESIS_CHAPTERS.forEach((chapter) => {
      if (y > 740) {
        doc.addPage();
        y = 52;
      }
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(11.5);
      doc.setTextColor(15, 23, 42);
      doc.text(`Chapitre ${chapter.number} — ${chapter.title}`, margin, y);
      y += 16;

      chapter.sections.forEach((sec) => {
        if (y > 745) {
          doc.addPage();
          y = 52;
        }
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(9.5);
        doc.setTextColor(30, 41, 59);
        doc.text(sec.heading, margin, y);
        y += 13;

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(8.8);
        doc.setTextColor(51, 65, 85);
        sec.body.forEach((paragraph) => {
          const wrapped = doc.splitTextToSize(paragraph, 505);
          if (y + wrapped.length * 11 > 785) {
            doc.addPage();
            y = 52;
          }
          doc.text(wrapped, margin, y);
          y += wrapped.length * 11 + 6;
        });
      });
      y += 8;
    });

    doc.save(`These-Gouvernance-ERP-Paiements-${profile.legalForm}-${new Date().toISOString().slice(0, 10)}.pdf`);
  };

  const activeChapter = THESIS_CHAPTERS.find((c) => c.id === activeChapterId) || THESIS_CHAPTERS[0];

  const liveRailCount = audit?.paymentRailsAudit.liveProductionRailsCount ?? 0;
  const missingStatutesCount = audit?.missingStatutoryFields.length ?? 9;

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6 font-sans">
      {/* Header & Executive Audit Strip */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4 border-b border-slate-800 pb-5">
        <div className="space-y-1">
          <div className="text-xs font-mono text-cyan-400">
            {isFr
              ? 'ERP Open Source · Paiements Régulés · Gouvernance SAS / SASU · Documentation Thèse'
              : 'Open-Source ERP · Regulated Payments · Corporate Governance (SAS/SASU) · Architecture Thesis'}
          </div>
          <h2 className="text-lg font-bold text-slate-100">
            {isFr
              ? 'Intégration ERP Open Source, Audit Paiements (ACPR / DGFiP / Cour des comptes) & Dossier SAS/SASU'
              : 'Open-Source ERP Integration, Regulated Payment Audit (ACPR / DGFiP) & Corporate Governance'}
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            {isFr
              ? 'Vérification transparente des rails de paiement, connecteurs ERP open source compatibles FEC/Factur-X, contrôle statutaire SAS/SASU (Expert-Comptable OEC & Commissaire aux Comptes CNCC) et mémoire complet des exigences et manques.'
              : 'Transparent verification of regulated payment rails, FEC/Factur-X open-source ERP connectors, statutory corporate governance (OEC Chartered Accountant & CNCC Auditor), and full requirements & gap thesis.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleDownloadThesisMarkdown}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>{isFr ? 'Thèse (.md)' : 'Thesis (.md)'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadThesisPdf}
            className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-xs font-semibold text-slate-950 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>{isFr ? 'Exporter Thèse PDF' : 'Export Thesis PDF'}</span>
          </button>
        </div>
      </div>

      {/* Honest 4-Metric Audit Bar (Single Elevation, Hairline Dividers, Tabular Numerals) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-800 border border-slate-800 rounded-lg bg-slate-950/60">
        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-400">
            {isFr ? 'ERP Open Source intégrés' : 'Integrated Open-Source ERPs'}
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-300">
            {isFr ? '6 connecteurs' : '6 connectors'}
          </div>
          <div className="text-[11px] text-slate-400">Dolibarr · Odoo CE · Tryton · ERPNext · FEC 18 col.</div>
        </div>

        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-400">
            {isFr ? 'Moyens de paiement (Code / Live)' : 'Payment Rails (Coded / Live)'}
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-amber-300">
            {isFr ? `5 codés / ${liveRailCount} en prod` : `5 coded / ${liveRailCount} live`}
          </div>
          <div className="text-[11px] text-slate-400">
            {liveRailCount > 0
              ? isFr
                ? 'Clés PSP détectées côté serveur'
                : 'Server-side PSP keys detected'
              : isFr
                ? 'Aucun PSP ACPR ni clé PISTE en prod'
                : 'No live ACPR PSP or PISTE key active'}
          </div>
        </div>

        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-400">
            {isFr ? `Statuts ${profile.legalForm} renseignés` : `${profile.legalForm} Statutory Fields`}
          </div>
          <div
            className={`text-xl font-bold font-mono tabular-nums ${
              missingStatutesCount === 0 ? 'text-emerald-400' : 'text-rose-400'
            }`}
          >
            {missingStatutesCount === 0
              ? isFr
                ? 'Complets (9/9)'
                : 'Complete (9/9)'
              : isFr
                ? `${9 - missingStatutesCount}/9 — Incomplet`
                : `${9 - missingStatutesCount}/9 — Incomplete`}
          </div>
          <div className="text-[11px] text-slate-400">
            {missingStatutesCount === 0
              ? isFr
                ? `SIREN ${profile.siren} vérifié (Luhn)`
                : `SIREN ${profile.siren} verified (Luhn)`
              : isFr
                ? `${missingStatutesCount} mention(s) légale(s) manquante(s)`
                : `${missingStatutesCount} statutory field(s) missing`}
          </div>
        </div>

        <div className="p-4 space-y-1">
          <div className="text-xs text-slate-400">
            {isFr ? 'Validation OEC & CAC' : 'OEC Accountant & Statutory Auditor'}
          </div>
          <div
            className={`text-xl font-bold font-mono tabular-nums ${
              audit?.oecReady ? 'text-emerald-400' : 'text-amber-300'
            }`}
          >
            OEC {audit?.oecReady ? (isFr ? 'Validé' : 'Verified') : isFr ? 'En attente' : 'Pending'}
          </div>
          <div className="text-[11px] text-slate-400">
            CAC:{' '}
            {audit?.cacLegallyMandatory
              ? isFr
                ? 'Obligatoire (Décret 2024-152)'
                : 'Mandatory (Decree 2024-152)'
              : isFr
                ? 'Sous seuils légaux (optionnel)'
                : 'Below statutory threshold (optional)'}
          </div>
        </div>
      </div>

      {/* Sub-Navigation Segmented Control */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg">
        {(
          [
            {
              id: 'clearance_legal',
              label: isFr
                ? 'Vérification Habilitations · Audit Avocat/Juge · Exports'
                : 'Clearance Verification · Lawyer & Judge Audit · Sheets / Word',
              icon: Gavel,
            },
            {
              id: 'erp',
              label: isFr ? '1. ERP Open Source & FEC' : '1. Open-Source ERP & FEC',
              icon: Database,
            },
            {
              id: 'payments',
              label: isFr ? '2. Paiements & Cour des comptes' : '2. Regulated Payments & Audit',
              icon: Landmark,
            },
            {
              id: 'statutes',
              label: isFr ? '3. Statuts SAS/SASU & OEC/CAC' : '3. Corporate Statutes & OEC/CAC',
              icon: Building2,
            },
            {
              id: 'thesis',
              label: isFr ? '4. Thèse des Besoins & Manques' : '4. Requirements & Gap Thesis',
              icon: BookOpen,
            },
            {
              id: 'legal_billing',
              label: isFr
                ? '5. Preuves Red/Purple/Blue & Factures UE (8 langues)'
                : '5. Red/Purple/Blue Evidence & EU Invoices (8 Languages)',
              icon: Languages,
            },
            {
              id: 'finance_security',
              label: isFr
                ? '6. Project & Trade Finance + 8 Modules Sécurité'
                : '6. Project & Trade Finance + 8 Security Modules',
              icon: Briefcase,
            },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = subTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSubTab(tab.id)}
              className={`px-3.5 py-2 rounded-md text-xs font-medium inline-flex items-center gap-2 transition-colors whitespace-nowrap ${
                active
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: OPEN SOURCE ERP HUB */}
      {subTab === 'erp' && (
        <div className="space-y-6">
          <div className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 font-mono">
                  <th className="py-2.5 px-3">ERP Open Source</th>
                  <th className="py-2.5 px-3">Licence</th>
                  <th className="py-2.5 px-3">Plan Comptable &amp; FEC (L.47 A-I)</th>
                  <th className="py-2.5 px-3">Factur-X / Chorus Pro</th>
                  <th className="py-2.5 px-3">Profil Cible</th>
                  <th className="py-2.5 px-3 text-right">Connecteur</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {OPEN_SOURCE_ERP_CATALOG.map((erp) => {
                  const isSelected = erp.id === selectedErpId;
                  return (
                    <tr
                      key={erp.id}
                      className={isSelected ? 'bg-cyan-950/25' : 'hover:bg-slate-950/60'}
                    >
                      <td className="py-3 px-3">
                        <div className="font-semibold text-slate-100">{erp.name}</div>
                        <div className="text-[11px] text-slate-400 font-mono">{erp.language}</div>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-300">{erp.license}</td>
                      <td className="py-3 px-3">
                        <div className="text-slate-200">{erp.pcgFrance}</div>
                        <div className="text-[11px] text-emerald-400 font-mono">{erp.fecNative}</div>
                      </td>
                      <td className="py-3 px-3 text-slate-300">{erp.facturXChorus}</td>
                      <td className="py-3 px-3 text-slate-400">{erp.recommendedFor}</td>
                      <td className="py-3 px-3 text-right">
                        <button
                          type="button"
                          onClick={() => setSelectedErpId(erp.id)}
                          className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap transition-colors ${
                            isSelected
                              ? 'bg-cyan-400 text-slate-950 font-semibold'
                              : 'bg-slate-800 hover:bg-slate-700 text-slate-200'
                          }`}
                        >
                          {isSelected ? 'Sélectionné' : 'Configurer'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Active Connector Config & Live FEC Generator */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 pt-2">
            <div className="lg:col-span-6 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50">
              <div className="space-y-1 border-b border-slate-800 pb-3">
                <div className="text-sm font-bold text-slate-100">
                  Configuration du connecteur : {selectedErp.name}
                </div>
                <div className="text-xs text-slate-400">
                  {selectedErp.protocol} · Variable serveur attendue :{' '}
                  <span className="font-mono text-cyan-300">{selectedErp.envVarKey}</span>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{selectedErp.strengthForSas}</p>

              <div className="space-y-3">
                <div className="space-y-1">
                  <label htmlFor="erp-url" className="text-xs font-medium text-slate-300 block">
                    URL HTTPS de l’instance ERP souveraine (UE)
                  </label>
                  <input
                    id="erp-url"
                    type="url"
                    value={erpBaseUrl}
                    onChange={(e) => setErpBaseUrl(e.target.value)}
                    placeholder="https://erp.votre-sas.fr"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="space-y-1">
                  <label htmlFor="erp-sync-mode" className="text-xs font-medium text-slate-300 block">
                    Sens de synchronisation comptable
                  </label>
                  <select
                    id="erp-sync-mode"
                    value={erpSyncMode}
                    onChange={(e) => setErpSyncMode(e.target.value as 'push_invoices_and_fec' | 'bidirectional')}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="push_invoices_and_fec">
                      Push Factures Ventes (Journal VT · 411/706/445710) + Export FEC
                    </option>
                    <option value="bidirectional">
                      Bidirectionnel : Factures + Lettrage bancaire camt.053 (Compte 512)
                    </option>
                  </select>
                </div>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <button
                    type="button"
                    disabled={isTestingErp}
                    onClick={handleTestErpSync}
                    className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50 whitespace-nowrap"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isTestingErp ? 'animate-spin' : ''}`} />
                    <span>{isTestingErp ? 'Vérification FEC...' : 'Tester le mapping & Générer FEC'}</span>
                  </button>

                  {erpTestResult && (
                    <button
                      type="button"
                      onClick={handleDownloadFecSample}
                      className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Télécharger FEC (.txt 18 col.)</span>
                    </button>
                  )}
                </div>

                {erpError && <div className="text-xs text-rose-400">{erpError}</div>}
              </div>
            </div>

            <div className="lg:col-span-6 space-y-3 border border-slate-800 rounded-lg p-5 bg-slate-950/50">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="text-sm font-bold text-slate-100">
                  Aperçu d’écriture FEC (Art. L.47 A-I LPF)
                </div>
                <span className="text-[11px] font-mono text-slate-400">
                  {erpTestResult
                    ? erpTestResult.mode === 'LIVE_READY'
                      ? 'LIVE READY'
                      : 'DRY-RUN VÉRIFIÉ'
                    : 'EN ATTENTE DE TEST'}
                </span>
              </div>

              {erpTestResult ? (
                <div className="space-y-3">
                  <p className="text-xs text-amber-200 leading-relaxed">{erpTestResult.notice}</p>
                  <div className="flex flex-wrap items-center gap-4 text-xs font-mono tabular-nums text-slate-300">
                    <span>Débit : {erpTestResult.debitTotalEur.toFixed(2)} €</span>
                    <span aria-hidden="true">·</span>
                    <span>Crédit : {erpTestResult.creditTotalEur.toFixed(2)} €</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-emerald-400">
                      Équilibre partie double : {erpTestResult.doubleEntryBalanced ? 'VALIDE' : 'ERREUR'}
                    </span>
                  </div>
                  <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[10px] font-mono text-slate-300 overflow-x-auto whitespace-pre leading-relaxed">
                    {erpTestResult.fecSampleTsv}
                  </pre>
                </div>
              ) : (
                <div className="py-8 text-center space-y-2">
                  <p className="text-xs text-slate-400">
                    Lancez un test de synchronisation pour générer une écriture équilibrée (comptes 411000 / 706000 / 445710) au format réglementaire FEC 18 colonnes.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: PAYMENT RAILS & COUR DES COMPTES AUDIT */}
      {subTab === 'payments' && (
        <div className="space-y-5">
          <div className="p-4 rounded-lg bg-slate-950 border border-amber-800/60 space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
              <Scale className="w-4 h-4 shrink-0" />
              <span>Clarification juridique essentielle : Cour des comptes vs ACPR / DGFiP / Chorus Pro</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              En droit français, la <strong>Cour des comptes</strong> ne certifie pas les moyens de paiement privés : elle contrôle la régularité des comptes publics (Décret GBCP n° 2012-1246). Pour que vos encaissements soient irréprochables face à un contrôle public et bancaire, vos rails doivent être adossés à un <strong>PSP agréé ACPR / Banque de France (DSP2)</strong>, au portail public <strong>Chorus Pro (DGFiP / AIFE)</strong> pour tout client public B2G, et à la norme <strong>PCI-DSS v4.0.1 SAQ-A</strong>.
            </p>
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 font-mono">
                  <th className="py-2.5 px-3">Moyen de Paiement</th>
                  <th className="py-2.5 px-3">Autorité / Norme</th>
                  <th className="py-2.5 px-3">Dans le Code</th>
                  <th className="py-2.5 px-3">Production Live</th>
                  <th className="py-2.5 px-3">Prérequis d’activation réelle</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {PAYMENT_RAILS_AUDIT.map((rail) => {
                  const isLive =
                    rail.envCheckKey === 'bankIban'
                      ? Boolean(profile.capitalDepositBank.trim() && audit?.statutesComplete)
                      : Boolean(audit?.paymentRailsAudit[rail.envCheckKey]);

                  return (
                    <tr key={rail.id} className="hover:bg-slate-950/60 align-top">
                      <td className="py-3 px-3 space-y-1">
                        <div className="font-semibold text-slate-100">{rail.label}</div>
                        <div className="text-[11px] text-slate-400">{rail.sector}</div>
                      </td>
                      <td className="py-3 px-3 space-y-1">
                        <div className="text-slate-200">{rail.regulator}</div>
                        <div className="text-[11px] text-slate-400">{rail.courDesComptesRole}</div>
                      </td>
                      <td className="py-3 px-3 font-mono text-emerald-400 whitespace-nowrap">
                        Implémenté
                      </td>
                      <td className="py-3 px-3 font-mono whitespace-nowrap">
                        {isLive ? (
                          <span className="text-emerald-400 inline-flex items-center gap-1">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>Actif</span>
                          </span>
                        ) : (
                          <span className="text-rose-400 inline-flex items-center gap-1">
                            <XCircle className="w-3.5 h-3.5" />
                            <span>Non connecté (Sandbox)</span>
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-3 text-slate-300 leading-relaxed">
                        {rail.productionRequirement}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: STATUTS SAS / SASU & EXPERT-COMPTABLE (OEC) / CAC (CNCC) */}
      {subTab === 'statutes' && (
        <form onSubmit={handleSaveProfile} className="space-y-6">
          {/* Missing Fields Transparent Alert */}
          {audit && !audit.statutesComplete ? (
            <div className="p-4 rounded-lg bg-rose-950/25 border border-rose-800/60 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-rose-300">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  Vérification statutaire : votre dossier {profile.legalForm} est incomplet ({audit.missingStatutoryFields.length} mentions obligatoires manquantes — Art. R.123-237 C. com.)
                </span>
              </div>
              <div className="text-xs text-slate-300">
                Éléments manquants : {audit.missingStatutoryFields.join(' · ')}
              </div>
            </div>
          ) : audit?.statutesComplete ? (
            <div className="p-4 rounded-lg bg-emerald-950/25 border border-emerald-800/60 flex items-center gap-2 text-xs text-emerald-300">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>
                Toutes les mentions statutaires obligatoires ({profile.legalForm} · SIREN {profile.siren} valide Luhn) sont renseignées.
              </span>
            </div>
          ) : null}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left: SAS/SASU Legal Identity */}
            <div className="lg:col-span-7 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h3 className="text-sm font-bold text-slate-100">
                  1. Mentions Statutaires SAS / SASU (Art. R.123-237 &amp; R.123-238 C. com.)
                </h3>
                <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded-md font-mono text-xs">
                  {(['SASU', 'SAS'] as const).map((form) => (
                    <button
                      key={form}
                      type="button"
                      onClick={() => setProfile((p) => ({ ...p, legalForm: form }))}
                      className={`px-2.5 py-1 rounded transition-colors ${
                        profile.legalForm === form
                          ? 'bg-cyan-400 text-slate-950 font-bold'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {form}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-xs">
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Dénomination sociale</label>
                  <input
                    type="text"
                    value={profile.companyName}
                    onChange={(e) => setProfile((p) => ({ ...p, companyName: e.target.value }))}
                    placeholder="Ex. AegisCore Sovereign Cyber SASU"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Capital social (€)</label>
                  <input
                    type="text"
                    value={profile.shareCapitalEur}
                    onChange={(e) => setProfile((p) => ({ ...p, shareCapitalEur: e.target.value }))}
                    placeholder="Ex. 10 000"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">SIREN (9 chiffres · contrôle Luhn)</label>
                  <input
                    type="text"
                    value={profile.siren}
                    onChange={(e) => setProfile((p) => ({ ...p, siren: e.target.value }))}
                    placeholder="Ex. 901234567"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">SIRET siège (14 chiffres)</label>
                  <input
                    type="text"
                    value={profile.siret}
                    onChange={(e) => setProfile((p) => ({ ...p, siret: e.target.value }))}
                    placeholder="Ex. 90123456700018"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Greffe / RCS d’immatriculation</label>
                  <input
                    type="text"
                    value={profile.rcsCity}
                    onChange={(e) => setProfile((p) => ({ ...p, rcsCity: e.target.value }))}
                    placeholder="Ex. RCS Paris / RCS Pointe-à-Pitre"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">N° TVA Intracommunautaire</label>
                  <input
                    type="text"
                    value={profile.vatNumber}
                    onChange={(e) => setProfile((p) => ({ ...p, vatNumber: e.target.value }))}
                    placeholder="Ex. FR12901234567"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Code APE / NAF</label>
                  <input
                    type="text"
                    value={profile.apeCode}
                    onChange={(e) => setProfile((p) => ({ ...p, apeCode: e.target.value }))}
                    placeholder="6201Z (Programmation) / 6202A"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Date signature statuts / dépôt INPI</label>
                  <input
                    type="date"
                    value={profile.statutesSignedDate}
                    onChange={(e) => setProfile((p) => ({ ...p, statutesSignedDate: e.target.value }))}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="sm:col-span-2 space-y-1">
                  <label className="text-slate-300 font-medium block">Siège social complet</label>
                  <input
                    type="text"
                    value={profile.registeredAddress}
                    onChange={(e) => setProfile((p) => ({ ...p, registeredAddress: e.target.value }))}
                    placeholder="N°, Rue, Code postal, Ville, France"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Président (Représentant légal)</label>
                  <input
                    type="text"
                    value={profile.presidentName}
                    onChange={(e) => setProfile((p) => ({ ...p, presidentName: e.target.value }))}
                    placeholder="Nom et prénom du Président"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Banque de dépôt du capital / Clôture</label>
                  <input
                    type="text"
                    value={profile.capitalDepositBank}
                    onChange={(e) => setProfile((p) => ({ ...p, capitalDepositBank: e.target.value }))}
                    placeholder="Ex. BNP Paribas / Qonto · Clôture 31/12"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
            </div>

            {/* Right: Expert-Comptable (OEC) & Commissaire aux Comptes (CAC / CNCC) */}
            <div className="lg:col-span-5 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50">
              <div className="border-b border-slate-800 pb-3 space-y-1">
                <h3 className="text-sm font-bold text-slate-100">
                  2. Expert-Comptable (OEC) &amp; Commissaire aux Comptes (CAC)
                </h3>
                <p className="text-[11px] text-slate-400">
                  Incompatibilité légale (Art. L.821-27 C. com.) : le CAC doit être un cabinet distinct de l’Expert-Comptable.
                </p>
              </div>

              <div className="space-y-3 text-xs">
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Cabinet d’Expertise Comptable (OEC)</label>
                  <input
                    type="text"
                    value={profile.expertComptableFirm}
                    onChange={(e) => setProfile((p) => ({ ...p, expertComptableFirm: e.target.value }))}
                    placeholder="Nom du cabinet inscrit à l'OEC"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">N° d’inscription Ordre des Experts-Comptables</label>
                  <input
                    type="text"
                    value={profile.expertComptableOecNumber}
                    onChange={(e) => setProfile((p) => ({ ...p, expertComptableOecNumber: e.target.value }))}
                    placeholder="Ex. 14-000XXXXX-01"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-2 pt-1">
                  <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={profile.oecEngagementLetterSigned}
                      onChange={(e) => setProfile((p) => ({ ...p, oecEngagementLetterSigned: e.target.checked }))}
                      className="rounded border-slate-700 bg-slate-900"
                    />
                    <span>Lettre de mission OEC signée (tenue/révision &amp; FEC)</span>
                  </label>
                  <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={profile.oecValidated}
                      onChange={(e) => setProfile((p) => ({ ...p, oecValidated: e.target.checked }))}
                      className="rounded border-slate-700 bg-slate-900"
                    />
                    <span>Validation formelle du schéma TVA/PCG par l’Expert-Comptable</span>
                  </label>
                </div>

                <div className="border-t border-slate-800 pt-3 space-y-2.5">
                  <div className="text-xs font-semibold text-slate-200">
                    Seuils légaux CAC — Décret n° 2024-152 (obligatoire si 2/3 dépassés)
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="space-y-1">
                      <label className="text-[11px] text-slate-400 block">Bilan (€ &gt; 5M)</label>
                      <input
                        type="number"
                        min={0}
                        value={profile.balanceSheetTotalEur}
                        onChange={(e) => setProfile((p) => ({ ...p, balanceSheetTotalEur: Number(e.target.value) }))}
                        className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11px] text-slate-400 block">CA HT (€ &gt; 10M)</label>
                      <input
                        type="number"
                        min={0}
                        value={profile.annualRevenueEur}
                        onChange={(e) => setProfile((p) => ({ ...p, annualRevenueEur: Number(e.target.value) }))}
                        className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11px] text-slate-400 block">Salariés (&gt; 50)</label>
                      <input
                        type="number"
                        min={0}
                        value={profile.headcount}
                        onChange={(e) => setProfile((p) => ({ ...p, headcount: Number(e.target.value) }))}
                        className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                      />
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-slate-300 font-medium block">Régime Commissaire aux Comptes (CNCC)</label>
                    <select
                      value={profile.cacAppointmentMode}
                      onChange={(e) =>
                        setProfile((p) => ({
                          ...p,
                          cacAppointmentMode: e.target.value as CorporateGovernanceProfile['cacAppointmentMode'],
                        }))
                      }
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      <option value="NOT_REQUIRED_UNDER_THRESHOLDS">
                        Non requis légalement (sous seuils Décret 2024-152)
                      </option>
                      <option value="VOLUNTARY_3Y_PE">
                        Nomination volontaire — Audit Légal PE (3 exercices)
                      </option>
                      <option value="MANDATORY_6Y">
                        Mandat légal obligatoire (6 exercices · CNCC)
                      </option>
                    </select>
                  </div>

                  {profile.cacAppointmentMode !== 'NOT_REQUIRED_UNDER_THRESHOLDS' && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      <input
                        type="text"
                        value={profile.cacFirm}
                        onChange={(e) => setProfile((p) => ({ ...p, cacFirm: e.target.value }))}
                        placeholder="Cabinet CAC indépendant"
                        className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                      />
                      <input
                        type="text"
                        value={profile.cacCnccNumber}
                        onChange={(e) => setProfile((p) => ({ ...p, cacCnccNumber: e.target.value }))}
                        placeholder="N° CNCC / CRCC"
                        className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100"
                      />
                      <label className="sm:col-span-2 flex items-center gap-2 text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={profile.cacValidated}
                          onChange={(e) => setProfile((p) => ({ ...p, cacValidated: e.target.checked }))}
                          className="rounded border-slate-700 bg-slate-900"
                        />
                        <span>Mandat CAC accepté et publié au greffe (JAL / RCS)</span>
                      </label>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
            <div className="text-xs">
              {profileError && <span className="text-rose-400">{profileError}</span>}
              {profileSavedNotice && <span className="text-emerald-400">{profileSavedNotice}</span>}
            </div>
            <button
              type="submit"
              disabled={isSavingProfile}
              className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50 whitespace-nowrap"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{isSavingProfile ? 'Vérification...' : 'Enregistrer & Auditer le Dossier SAS/SASU'}</span>
            </button>
          </div>
        </form>
      )}

      {/* TAB 4: ACADEMIC THESIS & UNFILTERED GAP ANALYSIS */}
      {subTab === 'thesis' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Chapter Index */}
          <div className="lg:col-span-4 space-y-2 border border-slate-800 rounded-lg p-4 bg-slate-950/60">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
              <span className="text-xs font-bold text-slate-200">Sommaire du Mémoire</span>
              <button
                type="button"
                onClick={handleCopyThesis}
                className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
              >
                {copiedThesis ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                <span>{copiedThesis ? 'Copié' : 'Copier tout'}</span>
              </button>
            </div>
            <div className="space-y-1">
              {THESIS_CHAPTERS.map((ch) => {
                const active = ch.id === activeChapterId;
                return (
                  <button
                    key={ch.id}
                    type="button"
                    onClick={() => setActiveChapterId(ch.id)}
                    className={`w-full text-left p-2.5 rounded-lg transition-colors space-y-0.5 ${
                      active
                        ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/35'
                        : 'text-slate-300 hover:bg-slate-900 border border-transparent'
                    }`}
                  >
                    <div className="text-[11px] font-mono text-slate-400">Chapitre {ch.number}</div>
                    <div className="text-xs font-semibold leading-snug">{ch.title}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Active Chapter Reader */}
          <article className="lg:col-span-8 space-y-5 border border-slate-800 rounded-lg p-6 bg-slate-950/60">
            <header className="space-y-1.5 border-b border-slate-800 pb-4">
              <div className="text-xs font-mono text-cyan-400">
                Chapitre {activeChapter.number} · Documentation académique &amp; audit de conformité
              </div>
              <h3 className="text-base font-bold text-slate-100">{activeChapter.title}</h3>
              <p className="text-xs text-slate-400 leading-relaxed">{activeChapter.subtitle}</p>
            </header>

            <div className="space-y-6">
              {activeChapter.sections.map((sec) => (
                <div key={sec.heading} className="space-y-2.5">
                  <h4 className="text-sm font-semibold text-slate-100">{sec.heading}</h4>
                  {sec.body.map((paragraph, idx) => (
                    <p key={idx} className="text-xs text-slate-300 leading-relaxed">
                      {paragraph}
                    </p>
                  ))}
                  {sec.table && (
                    <div className="overflow-x-auto border border-slate-800 rounded-lg mt-2">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="bg-slate-900 border-b border-slate-800 text-slate-400 font-mono">
                            {sec.table.headers.map((h) => (
                              <th key={h} className="py-2 px-3">
                                {h}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/80">
                          {sec.table.rows.map((row, rIdx) => (
                            <tr key={rIdx}>
                              {row.map((cell, cIdx) => (
                                <td key={cIdx} className="py-2 px-3 text-slate-300">
                                  {cell}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              ))}
            </div>

            <footer className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                <span>Audit sincère — aucune certification juridique, comptable ou bancaire fictive.</span>
              </span>
              <span className="inline-flex items-center gap-1.5 font-mono">
                <FileCheck2 className="w-3.5 h-3.5 text-cyan-400" />
                <span>LPF L.47 A-I · Décret 2024-152 · GBCP · DSP2</span>
              </span>
            </footer>
          </article>
        </div>
      )}

      {/* TAB 5: RED / PURPLE / BLUE TEAM LEGAL DOCUMENTARY EVIDENCE & 8-LANGUAGE EU INVOICING */}
      {subTab === 'legal_billing' && (
        <RedPurpleBlueLegalBilling
          supplierLegalForm={profile.legalForm}
          supplierName={profile.companyName}
          supplierSiren={profile.siren}
          supplierSiret={profile.siret}
          supplierVat={profile.vatNumber}
          supplierAddress={profile.registeredAddress}
          supplierRcs={profile.rcsCity}
        />
      )}

      {/* TAB 6: MISSED SECURITY SOLUTIONS & PROJECT / TRADE FINANCE PROPOSAL */}
      {subTab === 'finance_security' && <MissedSecurityAndFinancePanel />}

      {/* TAB 7: SECURITY CLEARANCE VERIFICATION, LAWYER & JUDGE AUDIT & GOOGLE SHEETS / WORD EXPORT */}
      {subTab === 'clearance_legal' && (
        <SecurityClearanceAndLegalExportPanel
          supplierLegalForm={profile.legalForm}
          supplierName={profile.companyName}
          supplierSiren={profile.siren}
          supplierSiret={profile.siret}
          supplierRcs={profile.rcsCity}
          supplierAddress={profile.registeredAddress}
        />
      )}
    </section>
  );
};
