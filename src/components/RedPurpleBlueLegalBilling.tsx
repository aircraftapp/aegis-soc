import React, { useEffect, useState, useMemo } from 'react';
import {
  FileCheck2,
  ShieldAlert,
  ShieldCheck,
  Languages,
  Download,
  Lock,
  Plus,
  Copy,
  Check,
  Scale,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { useI18n } from '../i18n/translations';

export type SecurityTeamDiscipline = 'RED_TEAM' | 'PURPLE_TEAM' | 'BLUE_TEAM';

export type EuInvoiceLang = 'fr' | 'en' | 'de' | 'es' | 'it' | 'nl' | 'pt' | 'pl';

interface EuLangTemplate {
  code: EuInvoiceLang;
  label: string;
  countryHint: string;
  invoiceTitle: string;
  evidenceTitle: string;
  supplierLabel: string;
  clientLabel: string;
  serviceDescriptionLabel: string;
  amountHtLabel: string;
  vatLabel: string;
  totalTtcLabel: string;
  reverseChargeNote: string;
  domesticVatNote: string;
  paymentTermsTitle: string;
  paymentTermsBody: string;
  legalTraceClauseTitle: string;
  legalTraceClauseBody: string;
  acceptanceSignoff: string;
  teamLabels: Record<SecurityTeamDiscipline, string>;
}

const EU_LANG_TEMPLATES: Record<EuInvoiceLang, EuLangTemplate> = {
  fr: {
    code: 'fr',
    label: 'Français (FR)',
    countryHint: 'France · Belgique · Luxembourg',
    invoiceTitle: 'FACTURE DE PRESTATIONS CYBERSÉCURITÉ & ATTESTATION DE PREUVE LÉGALE',
    evidenceTitle: 'Dossier de Preuves Documentaires & Chaîne de Traçabilité (Red / Purple / Blue Team)',
    supplierLabel: 'Prestataire (SAS / SASU)',
    clientLabel: 'Client / Donneur d’ordre',
    serviceDescriptionLabel: 'Prestation cyber & référence de trace légale',
    amountHtLabel: 'Montant HT (EUR)',
    vatLabel: 'TVA',
    totalTtcLabel: 'Net à Payer (EUR)',
    reverseChargeNote: 'Autoliquidation de la TVA par le preneur — Art. 283-2 CGI / Directive 2006/112/CE Art. 196 (0 %)',
    domesticVatNote: 'TVA française applicable au taux normal de 20,0 % (Art. 278 CGI)',
    paymentTermsTitle: 'Conditions de règlement & pénalités légales (Directive UE 2011/7/UE & Art. L.441-10 C. com.)',
    paymentTermsBody:
      'Paiement exigible à 30 jours date de facture par virement SEPA Instant (ISO 20022), Chorus Pro (B2G) ou prélèvement SEPA B2B. Tout retard entraîne de plein droit des pénalités au taux BCE + 10 points et une indemnité forfaitaire de recouvrement de 40 €.',
    legalTraceClauseTitle: 'Chaîne de garde probatoire & Autorisation écrite (RoE / Art. 323-1 C. pénal / DORA Art. 26)',
    legalTraceClauseBody:
      'Les opérations Red Team, Purple Team et Blue Team ont été exécutées strictement dans le périmètre écrit et horodaté autorisé par le client. Chaque livrable est scellé par empreinte SHA-256 et signature PQC ML-DSA-65 afin de garantir son intégrité probatoire devant toute autorité judiciaire ou de supervision (ANSSI, ACPR, CNIL, Cour des comptes).',
    acceptanceSignoff: 'Bon pour réception de service, validation des traces documentaires et ordre de paiement',
    teamLabels: {
      RED_TEAM: 'Red Team — Intrusion autorisée & TLPT (DORA Art. 26)',
      PURPLE_TEAM: 'Purple Team — Émulation adversaire & Validation détection',
      BLUE_TEAM: 'Blue Team — SOC, Forensique & Réponse à incident (RFC 3227)',
    },
  },
  en: {
    code: 'en',
    label: 'English (EN)',
    countryHint: 'Ireland · EU Cross-Border · International',
    invoiceTitle: 'CYBERSECURITY SERVICES INVOICE & LEGAL EVIDENCE ATTESTATION',
    evidenceTitle: 'Documentary Legal Evidence & Chain-of-Custody Dossier (Red / Purple / Blue Team)',
    supplierLabel: 'Service Provider (SAS / SASU)',
    clientLabel: 'Client / Contracting Entity',
    serviceDescriptionLabel: 'Cybersecurity Engagement & Legal Trace Reference',
    amountHtLabel: 'Net Amount (EUR)',
    vatLabel: 'VAT',
    totalTtcLabel: 'Total Payable (EUR)',
    reverseChargeNote: 'EU B2B Reverse Charge — Council Directive 2006/112/EC Art. 196 (0% VAT)',
    domesticVatNote: 'Standard French VAT applied at 20.0% (Art. 278 CGI)',
    paymentTermsTitle: 'Settlement Terms & Statutory Late Interest (EU Directive 2011/7/EU)',
    paymentTermsBody:
      'Payable within 30 days of invoice date via SEPA Instant (ISO 20022), SEPA B2B Direct Debit, Chorus Pro (B2G), or SWIFT Wire. Late payment accrues statutory interest (ECB rate + 10%) plus the EUR 40 statutory recovery compensation.',
    legalTraceClauseTitle: 'Evidentiary Chain of Custody & Written Authorization (RoE / NIS2 / DORA Art. 26)',
    legalTraceClauseBody:
      'All Red Team, Purple Team, and Blue Team activities were conducted strictly within the client-signed Rules of Engagement (RoE). Every artifact is sealed with a SHA-256 digest and ML-DSA-65 signature to preserve legal admissibility before EU courts and supervisory authorities.',
    acceptanceSignoff: 'Confirmed for service delivery acceptance, legal trace verification, and payment release',
    teamLabels: {
      RED_TEAM: 'Red Team — Authorized Adversary Simulation & DORA TLPT',
      PURPLE_TEAM: 'Purple Team — Joint Detection Validation & MITRE Mapping',
      BLUE_TEAM: 'Blue Team — SOC Defense, Forensics & Incident Containment',
    },
  },
  de: {
    code: 'de',
    label: 'Deutsch (DE)',
    countryHint: 'Deutschland · Österreich · EU',
    invoiceTitle: 'RECHNUNG FÜR CYBERSICHERHEITSDIENSTLEISTUNGEN & RECHTSNACHWEIS',
    evidenceTitle: 'Dokumentarischer Beweis- & Nachweisbericht (Red / Purple / Blue Team)',
    supplierLabel: 'Leistungserbringer (SAS / SASU)',
    clientLabel: 'Auftraggeber',
    serviceDescriptionLabel: 'Sicherheitsleistung & Beweisreferenz',
    amountHtLabel: 'Nettobetrag (EUR)',
    vatLabel: 'USt. / MwSt.',
    totalTtcLabel: 'Gesamtbetrag (EUR)',
    reverseChargeNote: 'Steuerschuldnerschaft des Leistungsempfängers (Reverse Charge — Richtlinie 2006/112/EG Art. 196, 0 %)',
    domesticVatNote: 'Französische Mehrwertsteuer 20,0 %',
    paymentTermsTitle: 'Zahlungsbedingungen & Verzugsfolgen (EU-Richtlinie 2011/7/EU)',
    paymentTermsBody:
      'Zahlbar innerhalb von 30 Tagen nach Rechnungsdatum per SEPA-Echtzeitüberweisung (ISO 20022) oder SEPA-Firmenlastschrift. Bei Verzug fallen gesetzliche Verzugszinsen sowie 40 EUR Beitreibungspauschale an.',
    legalTraceClauseTitle: 'Beweismittelkette (Chain of Custody) & Schriftliche Freigabe (RoE / DORA Art. 26)',
    legalTraceClauseBody:
      'Sämtliche Red-, Purple- und Blue-Team-Maßnahmen wurden strikt im Rahmen der schriftlich genehmigten Rules of Engagement (RoE) durchgeführt und mit SHA-256 sowie ML-DSA-65 revisionssicher protokolliert.',
    acceptanceSignoff: 'Leistungsabnahme, Beweisprüfung und Zahlungsfreigabe bestätigt',
    teamLabels: {
      RED_TEAM: 'Red Team — Autorisierte Penetrationstests & DORA TLPT',
      PURPLE_TEAM: 'Purple Team — Gemeinsame Erkennungsvalidierung',
      BLUE_TEAM: 'Blue Team — SOC, Forensik & Vorfallbewältigung',
    },
  },
  es: {
    code: 'es',
    label: 'Español (ES)',
    countryHint: 'España · UE',
    invoiceTitle: 'FACTURA DE SERVICIOS DE CIBERSEGURIDAD Y ACREDITACIÓN PROBATORIA',
    evidenceTitle: 'Expediente de Evidencia Documental y Cadena de Custodia (Red / Purple / Blue Team)',
    supplierLabel: 'Prestador (SAS / SASU)',
    clientLabel: 'Cliente / Entidad Contratante',
    serviceDescriptionLabel: 'Servicio de ciberseguridad y referencia probatoria',
    amountHtLabel: 'Base Imponible (EUR)',
    vatLabel: 'IVA',
    totalTtcLabel: 'Total a Pagar (EUR)',
    reverseChargeNote: 'Inversión del sujeto pasivo UE — Directiva 2006/112/CE Art. 196 (IVA 0 %)',
    domesticVatNote: 'IVA francés estándar aplicado del 20,0 %',
    paymentTermsTitle: 'Condiciones de pago y demora (Directiva UE 2011/7/UE)',
    paymentTermsBody:
      'Pago a 30 días fecha factura mediante transferencia SEPA Instant (ISO 20022) o adeudo SEPA B2B. El retraso devengará intereses legales y la indemnización fija de 40 EUR por costes de cobro.',
    legalTraceClauseTitle: 'Cadena de custodia probatoria y Autorización escrita (RoE / DORA Art. 26)',
    legalTraceClauseBody:
      'Todas las actuaciones de Red, Purple y Blue Team se ejecutaron bajo Reglas de Enfrentamiento (RoE) firmadas. Cada artefacto está sellado con SHA-256 y ML-DSA-65 para validez legal en la UE.',
    acceptanceSignoff: 'Conforme para recepción del servicio, validación probatoria y orden de pago',
    teamLabels: {
      RED_TEAM: 'Red Team — Simulación autorizada de adversarios y TLPT DORA',
      PURPLE_TEAM: 'Purple Team — Validación conjunta de detección MITRE',
      BLUE_TEAM: 'Blue Team — SOC, análisis forense y respuesta a incidentes',
    },
  },
  it: {
    code: 'it',
    label: 'Italiano (IT)',
    countryHint: 'Italia · UE',
    invoiceTitle: 'FATTURA SERVIZI DI CYBERSECURITY E ATTESTAZIONE PROBATORIA',
    evidenceTitle: 'Fascicolo di Evidenza Documentale e Catena di Custodia (Red / Purple / Blue Team)',
    supplierLabel: 'Fornitore (SAS / SASU)',
    clientLabel: 'Cliente / Committente',
    serviceDescriptionLabel: 'Prestazione cybersecurity e riferimento traccia legale',
    amountHtLabel: 'Imponibile (EUR)',
    vatLabel: 'IVA',
    totalTtcLabel: 'Totale Dovuto (EUR)',
    reverseChargeNote: 'Inversione contabile UE (Reverse Charge — Direttiva 2006/112/CE Art. 196, IVA 0%)',
    domesticVatNote: 'IVA francese ordinaria al 20,0%',
    paymentTermsTitle: 'Termini di pagamento (Direttiva UE 2011/7/UE)',
    paymentTermsBody:
      'Pagamento entro 30 giorni dalla data fattura tramite bonifico SEPA Instant (ISO 20022) o addebito SEPA B2B. In caso di ritardo si applicano interessi moratori e indennità fissa di 40 EUR.',
    legalTraceClauseTitle: 'Catena di custodia probatoria e Autorizzazione scritta (RoE / DORA Art. 26)',
    legalTraceClauseBody:
      'Le attività Red, Purple e Blue Team sono state svolte esclusivamente nel perimetro autorizzato per iscritto (RoE) e sigillate con hash SHA-256 e firma ML-DSA-65 per pieno valore probatorio.',
    acceptanceSignoff: 'Accettazione della prestazione, verifica tracce legali e autorizzazione al pagamento',
    teamLabels: {
      RED_TEAM: 'Red Team — Simulazione autorizzata e test TLPT DORA',
      PURPLE_TEAM: 'Purple Team — Validazione congiunta di rilevamento',
      BLUE_TEAM: 'Blue Team — SOC, informatica forense e risposta incidenti',
    },
  },
  nl: {
    code: 'nl',
    label: 'Nederlands (NL)',
    countryHint: 'Nederland · België · EU',
    invoiceTitle: 'FACTUUR CYBERSECURITYDIENSTEN & JURIDISCHE BEWIJSVOERING',
    evidenceTitle: 'Documentair Bewijsdossier & Chain of Custody (Red / Purple / Blue Team)',
    supplierLabel: 'Dienstverlener (SAS / SASU)',
    clientLabel: 'Opdrachtgever',
    serviceDescriptionLabel: 'Cybersecuritydienst & juridische spoorreferentie',
    amountHtLabel: 'Nettobedrag (EUR)',
    vatLabel: 'BTW',
    totalTtcLabel: 'Totaal te voldoen (EUR)',
    reverseChargeNote: 'BTW verlegd (EU B2B — Richtlijn 2006/112/EG Art. 196, 0% BTW)',
    domesticVatNote: 'Franse BTW 20,0%',
    paymentTermsTitle: 'Betalingsvoorwaarden (EU-Richtlijn 2011/7/EU)',
    paymentTermsBody:
      'Betaling binnen 30 dagen na factuurdatum via SEPA Instant (ISO 20022) of SEPA B2B-incasso. Bij te late betaling zijn wettelijke rente en 40 EUR invorderingskosten verschuldigd.',
    legalTraceClauseTitle: 'Bewijsketen (Chain of Custody) & Schriftelijke Machtiging (RoE / DORA Art. 26)',
    legalTraceClauseBody:
      'Alle Red-, Purple- en Blue-Team-werkzaamheden zijn strikt binnen de schriftelijk goedgekeurde Rules of Engagement (RoE) uitgevoerd en cryptografisch verzegeld met SHA-256 en ML-DSA-65.',
    acceptanceSignoff: 'Akkoord voor oplevering, juridische spoorcontrole en betalingsvrijgave',
    teamLabels: {
      RED_TEAM: 'Red Team — Geautoriseerde aanvalssimulatie & DORA TLPT',
      PURPLE_TEAM: 'Purple Team — Gezamenlijke detectievalidatie',
      BLUE_TEAM: 'Blue Team — SOC, forensisch onderzoek & incidentrespons',
    },
  },
  pt: {
    code: 'pt',
    label: 'Português (PT)',
    countryHint: 'Portugal · UE',
    invoiceTitle: 'FATURA DE SERVIÇOS DE CIBERSEGURANÇA E PROVA DOCUMENTAL',
    evidenceTitle: 'Dossiê de Prova Documental e Cadeia de Custódia (Red / Purple / Blue Team)',
    supplierLabel: 'Prestador (SAS / SASU)',
    clientLabel: 'Cliente / Entidade Contratante',
    serviceDescriptionLabel: 'Serviço de cibersegurança e referência probatória',
    amountHtLabel: 'Valor Líquido (EUR)',
    vatLabel: 'IVA',
    totalTtcLabel: 'Total a Pagar (EUR)',
    reverseChargeNote: 'Autoliquidação IVA UE — Diretiva 2006/112/CE Art. 196 (0% IVA)',
    domesticVatNote: 'IVA francês padrão de 20,0%',
    paymentTermsTitle: 'Condições de pagamento (Diretiva UE 2011/7/UE)',
    paymentTermsBody:
      'Pagamento a 30 dias da data da fatura por transferência SEPA Instant (ISO 20022) ou débito direto SEPA B2B. O atraso implica juros legais e indemnização mínima de 40 EUR.',
    legalTraceClauseTitle: 'Cadeia de custódia probatória e Autorização escrita (RoE / DORA Art. 26)',
    legalTraceClauseBody:
      'Todas as operações de Red, Purple e Blue Team foram realizadas estritamente dentro das Regras de Envolvimento (RoE) assinadas e seladas com SHA-256 e ML-DSA-65.',
    acceptanceSignoff: 'Confirmado para aceitação de serviço, verificação documental e liquidação',
    teamLabels: {
      RED_TEAM: 'Red Team — Simulação autorizada e TLPT DORA',
      PURPLE_TEAM: 'Purple Team — Validação conjunta de deteção',
      BLUE_TEAM: 'Blue Team — SOC, perícia forense e resposta a incidentes',
    },
  },
  pl: {
    code: 'pl',
    label: 'Polski (PL)',
    countryHint: 'Polska · UE',
    invoiceTitle: 'FAKTURA ZA USŁUGI CYBERBEZPIECZEŃSTWA I POŚWIADCZENIE DOWODOWE',
    evidenceTitle: 'Dokumentacja Dowodowa i Łańcuch Dowodowy (Red / Purple / Blue Team)',
    supplierLabel: 'Usługodawca (SAS / SASU)',
    clientLabel: 'Klient / Zamawiający',
    serviceDescriptionLabel: 'Usługa cyberbezpieczeństwa i referencja śladu prawnego',
    amountHtLabel: 'Kwota netto (EUR)',
    vatLabel: 'VAT',
    totalTtcLabel: 'Do zapłaty (EUR)',
    reverseChargeNote: 'Odwrotne obciążenie UE (Reverse Charge — Dyrektywa 2006/112/WE Art. 196, 0% VAT)',
    domesticVatNote: 'Francuski podatek VAT 20,0%',
    paymentTermsTitle: 'Warunki płatności (Dyrektywa UE 2011/7/UE)',
    paymentTermsBody:
      'Płatność w terminie 30 dni od daty wystawienia faktury przelewem SEPA Instant (ISO 20022) lub poleceniem zapłaty SEPA B2B. Opóźnienie skutkuje odsetkami ustawowymi i rekompensatą 40 EUR.',
    legalTraceClauseTitle: 'Łańcuch dowodowy (Chain of Custody) i Pisemna Zgoda (RoE / DORA Art. 26)',
    legalTraceClauseBody:
      'Wszystkie działania Red, Purple i Blue Team zostały przeprowadzone ściśle w ramach pisemnie zatwierdzonych zasad (RoE) i zabezpieczone skrótem SHA-256 oraz podpisem ML-DSA-65.',
    acceptanceSignoff: 'Potwierdzenie odbioru usługi, weryfikacji śladów prawnych i zlecenia zapłaty',
    teamLabels: {
      RED_TEAM: 'Red Team — Autoryzowana symulacja ataku i DORA TLPT',
      PURPLE_TEAM: 'Purple Team — Wspólna walidacja detekcji',
      BLUE_TEAM: 'Blue Team — SOC, informatyka śledcza i reagowanie na incydenty',
    },
  },
};

export interface LegalEvidenceRecord {
  traceId: string;
  sealedAtUtc: string;
  team: SecurityTeamDiscipline;
  clientOrganization: string;
  clientCountry: string;
  clientVatNumber: string;
  engagementRef: string;
  scopeSummary: string;
  artifactHashInput: string;
  roeAuthorized: boolean;
  feeEurHt: number;
  vatRegime: 'EU_REVERSE_CHARGE_0' | 'FRANCE_VAT_20';
  sha256Digest: string;
  pqcSeal: string;
}

interface RedPurpleBlueLegalBillingProps {
  supplierLegalForm: 'SASU' | 'SAS';
  supplierName: string;
  supplierSiren: string;
  supplierSiret: string;
  supplierVat: string;
  supplierAddress: string;
  supplierRcs: string;
}

const INITIAL_TRACES: LegalEvidenceRecord[] = [
  {
    traceId: 'EVD-RED-2026-001',
    sealedAtUtc: '2026-11-26T14:20:00.000Z',
    team: 'RED_TEAM',
    clientOrganization: 'Pilote Banque & Paiements EU (Modèle)',
    clientCountry: 'DE',
    clientVatNumber: 'DE123456789',
    engagementRef: 'ROE-TLPT-DORA-2026-01',
    scopeSummary: 'Test d’intrusion Red Team autorisé (DORA Art. 26 TLPT) — périmètre DMZ & API paiement',
    artifactHashInput: 'pcap_tlpt_dmz_20261126.pcapng + rapport_poc_non_destructif.pdf',
    roeAuthorized: true,
    feeEurHt: 14500,
    vatRegime: 'EU_REVERSE_CHARGE_0',
    sha256Digest: '9f4a8c12e7b3091d5a2e41f8c30b19d2e7a481c5f023d9b7e1c4a8052f6d13a9',
    pqcSeal: 'ML-DSA-65:4c8e12a90b77f31c8e4d91a03b6f72c1',
  },
  {
    traceId: 'EVD-PRP-2026-002',
    sealedAtUtc: '2026-11-26T18:05:00.000Z',
    team: 'PURPLE_TEAM',
    clientOrganization: 'Opérateur Maritime & Portuaire EU (Modèle)',
    clientCountry: 'FR',
    clientVatNumber: 'FR42888999000',
    engagementRef: 'PRP-MITRE-AIS-2026-04',
    scopeSummary: 'Exercice Purple Team conjoint — validation règles SIEM/EDR sur T1071.001 & spoofing AIS/SATCOM',
    artifactHashInput: 'mitre_navigator_layer_v3.json + sigma_validation_matrix.csv',
    roeAuthorized: true,
    feeEurHt: 9800,
    vatRegime: 'FRANCE_VAT_20',
    sha256Digest: '3d7e2b91a4c6082f1b9d5e3a7c4012f8e6a3c9d1b5048f2e7a1c6d3b9e042f81',
    pqcSeal: 'ML-DSA-65:7a2f90c31e54d82b0c19e4a76f3b81d4',
  },
  {
    traceId: 'EVD-BLU-2026-003',
    sealedAtUtc: '2026-11-27T04:15:00.000Z',
    team: 'BLUE_TEAM',
    clientOrganization: 'Opérateur Énergie & Réseau EU (Modèle)',
    clientCountry: 'NL',
    clientVatNumber: 'NL854321098B01',
    engagementRef: 'CSIRT-FORENSICS-RFC3227-09',
    scopeSummary: 'Confinement Blue Team, acquisition mémoire RAM RFC 3227 et notification préliminaire DORA Art. 19 (< 4h)',
    artifactHashInput: 'live_ram_k8s01.raw + wireshark_c2_trace.pcapng + timeline_dora_art19.json',
    roeAuthorized: true,
    feeEurHt: 11200,
    vatRegime: 'EU_REVERSE_CHARGE_0',
    sha256Digest: '7c1b4e89f2a053d6e8c1b4a79f023d5e8a6c1b4f90d2e7a3c5b8f1d4e029a6c3',
    pqcSeal: 'ML-DSA-65:1e9c44b82a70f61d9b3e20c54a8d73f2',
  },
];

export const RedPurpleBlueLegalBilling: React.FC<RedPurpleBlueLegalBillingProps> = ({
  supplierLegalForm,
  supplierName,
  supplierSiren,
  supplierSiret,
  supplierVat,
  supplierAddress,
  supplierRcs,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const mapAppLangToEu = (l: string): EuInvoiceLang =>
    l === 'fr' || l === 'en' || l === 'de' || l === 'es' ? l : 'en';
  const [selectedLang, setSelectedLang] = useState<EuInvoiceLang>(() => mapAppLangToEu(lang));
  useEffect(() => {
    setSelectedLang(mapAppLangToEu(lang));
  }, [lang]);
  const [traces, setTraces] = useState<LegalEvidenceRecord[]>(INITIAL_TRACES);
  const [selectedTraceId, setSelectedTraceId] = useState<string>(INITIAL_TRACES[0].traceId);

  // New documentary trace & engagement form state
  const [team, setTeam] = useState<SecurityTeamDiscipline>('RED_TEAM');
  const [clientOrganization, setClientOrganization] = useState<string>('');
  const [clientCountry, setClientCountry] = useState<string>('FR');
  const [clientVatNumber, setClientVatNumber] = useState<string>('');
  const [engagementRef, setEngagementRef] = useState<string>('ROE-2026-EU-01');
  const [scopeSummary, setScopeSummary] = useState<string>('');
  const [artifactHashInput, setArtifactHashInput] = useState<string>('');
  const [feeEurHt, setFeeEurHt] = useState<number>(8500);
  const [vatRegime, setVatRegime] = useState<'EU_REVERSE_CHARGE_0' | 'FRANCE_VAT_20'>('FRANCE_VAT_20');
  const [roeAuthorized, setRoeAuthorized] = useState<boolean>(true);
  const [isSealing, setIsSealing] = useState<boolean>(false);
  const [sealError, setSealError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const tpl = EU_LANG_TEMPLATES[selectedLang];
  const selectedTrace = useMemo(
    () => traces.find((tr) => tr.traceId === selectedTraceId) || traces[0],
    [traces, selectedTraceId]
  );

  const handleSealEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    setSealError(null);

    if (!roeAuthorized) {
      setSealError(
        isFr
          ? 'Une autorisation écrite (Rules of Engagement / mandat d’intervention) est légalement obligatoire avant de sceller une trace Red/Purple/Blue Team.'
          : 'Written authorization (signed Rules of Engagement / service contract) is legally required before sealing a Red/Purple/Blue Team trace.'
      );
      return;
    }
    if (clientOrganization.trim().length < 2 || scopeSummary.trim().length < 8) {
      setSealError(
        isFr
          ? 'Renseignez le nom du client et le périmètre précis de la prestation / preuve documentaire.'
          : 'Please enter the client name and detailed engagement scope / documentary evidence summary.'
      );
      return;
    }

    setIsSealing(true);
    try {
      const res = await fetch('/api/governance/legal-evidence-bundle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          team,
          clientOrganization,
          clientCountry,
          clientVatNumber,
          engagementRef,
          scopeSummary,
          artifactHashInput,
          roeAuthorized,
          feeEurHt,
          vatRegime,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setSealError(data.error || 'Échec du scellement cryptographique de la preuve.');
      } else if (data.record) {
        setTraces((prev) => [data.record, ...prev]);
        setSelectedTraceId(data.record.traceId);
        setClientOrganization('');
        setScopeSummary('');
        setArtifactHashInput('');
      }
    } catch {
      setSealError('Erreur réseau lors du scellement SHA-256 côté serveur.');
    } finally {
      setIsSealing(false);
    }
  };

  const computeTotals = (rec: LegalEvidenceRecord) => {
    const vatRate = rec.vatRegime === 'FRANCE_VAT_20' ? 0.2 : 0;
    const vatAmount = Number((rec.feeEurHt * vatRate).toFixed(2));
    const totalTtc = Number((rec.feeEurHt + vatAmount).toFixed(2));
    return { vatRate, vatAmount, totalTtc };
  };

  const handleExportMultilingualInvoicePdf = (rec: LegalEvidenceRecord) => {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const margin = 44;
    let y = 48;
    const { vatRate, vatAmount, totalTtc } = computeTotals(rec);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13.5);
    doc.setTextColor(15, 23, 42);
    doc.text(tpl.invoiceTitle, margin, y);
    y += 18;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text(
      `Langue / Language: ${tpl.label} | Ref: ${rec.traceId} | RoE: ${rec.engagementRef} | UTC: ${rec.sealedAtUtc}`,
      margin,
      y
    );
    y += 20;

    autoTable(doc, {
      startY: y,
      head: [[tpl.supplierLabel, tpl.clientLabel]],
      body: [
        [
          `${supplierName || `[A COMPLETER — ${supplierLegalForm}]`}\nSIREN: ${supplierSiren || 'A completer'} | SIRET: ${supplierSiret || 'A completer'}\nRCS: ${supplierRcs || 'A completer'} | TVA: ${supplierVat || 'A completer'}\n${supplierAddress || 'Siege social a completer'}`,
          `${rec.clientOrganization}\nPays / Country: ${rec.clientCountry}\nTVA / VAT ID: ${rec.clientVatNumber || 'N/A'}\nDiscipline: ${tpl.teamLabels[rec.team]}`,
        ],
      ],
      styles: { fontSize: 8.5, cellPadding: 6 },
      headStyles: { fillColor: [15, 23, 42], textColor: [241, 245, 249] },
      margin: { left: margin, right: margin },
    });

    y = ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 90) + 18;

    autoTable(doc, {
      startY: y,
      head: [[tpl.serviceDescriptionLabel, tpl.amountHtLabel, `${tpl.vatLabel} (${Math.round(vatRate * 100)}%)`, tpl.totalTtcLabel]],
      body: [
        [
          `${tpl.teamLabels[rec.team]}\n${rec.scopeSummary}\nArtefacts: ${rec.artifactHashInput || 'Journal RoE & rapport PDF'}`,
          `${rec.feeEurHt.toFixed(2)} EUR`,
          `${vatAmount.toFixed(2)} EUR`,
          `${totalTtc.toFixed(2)} EUR`,
        ],
      ],
      styles: { fontSize: 8.5, cellPadding: 6 },
      headStyles: { fillColor: [30, 41, 59], textColor: [241, 245, 249] },
      margin: { left: margin, right: margin },
    });

    y = ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 90) + 16;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9);
    doc.setTextColor(15, 23, 42);
    doc.text(rec.vatRegime === 'EU_REVERSE_CHARGE_0' ? tpl.reverseChargeNote : tpl.domesticVatNote, margin, y);
    y += 18;

    const writeWrappedBlock = (title: string, body: string) => {
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text(title, margin, y);
      y += 13;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(51, 65, 85);
      const wrapped = doc.splitTextToSize(body, 505);
      doc.text(wrapped, margin, y);
      y += wrapped.length * 11 + 12;
    };

    writeWrappedBlock(tpl.paymentTermsTitle, tpl.paymentTermsBody);
    writeWrappedBlock(tpl.legalTraceClauseTitle, tpl.legalTraceClauseBody);

    doc.setFont('courier', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(15, 23, 42);
    doc.text(`SHA-256 Evidentiary Digest : ${rec.sha256Digest}`, margin, y);
    y += 12;
    doc.text(`PQC Cryptographic Seal     : ${rec.pqcSeal}`, margin, y);
    y += 22;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9);
    doc.text(`${tpl.acceptanceSignoff} : ___________________________`, margin, y);

    doc.save(`Facture-Preuve-${rec.traceId}-${selectedLang.toUpperCase()}.pdf`);
  };

  const handleExportEvidenceJson = (rec: LegalEvidenceRecord) => {
    const payload = {
      documentType: 'EU_MULTILINGUAL_CYBER_EVIDENCE_AND_PAYMENT_DOSSIER',
      language: selectedLang,
      languageLabel: tpl.label,
      supplier: {
        legalForm: supplierLegalForm,
        companyName: supplierName || null,
        siren: supplierSiren || null,
        siret: supplierSiret || null,
        vatNumber: supplierVat || null,
        rcsCity: supplierRcs || null,
      },
      evidenceAndBillingRecord: rec,
      computedTotals: computeTotals(rec),
      legalClause: tpl.legalTraceClauseBody,
      paymentTerms: tpl.paymentTermsBody,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Evidence-Chain-${rec.traceId}-${selectedLang.toUpperCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyDigest = (rec: LegalEvidenceRecord) => {
    navigator.clipboard.writeText(`${rec.traceId} | SHA-256: ${rec.sha256Digest} | ${rec.pqcSeal}`);
    setCopiedId(rec.traceId);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const activeTotals = computeTotals(selectedTrace);

  return (
    <div className="space-y-6">
      {/* Top Multilingual EU Language Selector Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border border-slate-800 rounded-lg p-4 bg-slate-950/60">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
            <Languages className="w-4 h-4 shrink-0" />
            <span>
              {isFr
                ? 'Facturation UE Multilingue (8 langues) & Preuves Documentaires Red / Purple / Blue Team'
                : 'Multilingual EU Invoicing (8 Languages) & Red / Purple / Blue Team Documentary Evidence'}
            </span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            {isFr
              ? 'Scellez vos preuves d’intervention (RoE signé, SHA-256, ML-DSA-65) et émettez instantanément des factures et procès-verbaux de réception conformes à la TVA européenne (autoliquidation B2B Art. 196 ou TVA FR 20 %) dans la langue officielle du client UE.'
              : 'Seal engagement evidence (signed RoE, SHA-256, ML-DSA-65) and instantly issue EU VAT-compliant invoices and service acceptance dossiers (B2B Reverse Charge Art. 196 or domestic 20% VAT) in the client’s official EU language.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {(Object.keys(EU_LANG_TEMPLATES) as EuInvoiceLang[]).map((code) => {
            const active = selectedLang === code;
            return (
              <button
                key={code}
                type="button"
                onClick={() => setSelectedLang(code)}
                className={`px-2.5 py-1.5 rounded-md text-xs font-mono transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-cyan-400 text-slate-950 font-bold'
                    : 'bg-slate-900 border border-slate-800 text-slate-300 hover:text-white'
                }`}
              >
                {code.toUpperCase()}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Two-Column Grid: Seal New Legal Trace + Live Multilingual Preview */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Log & Seal New Documentary Evidence + Billable Service */}
        <form
          onSubmit={handleSealEvidence}
          className="xl:col-span-5 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50"
        >
          <div className="space-y-1 border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Lock className="w-4 h-4 text-cyan-400" />
              <span>
                {isFr
                  ? 'Sceller une Preuve Légale & Prestation Facturable'
                  : 'Seal Legal Evidence & Billable Engagement'}
              </span>
            </h3>
            <p className="text-[11px] text-slate-400">
              {isFr
                ? 'Empreinte SHA-256 calculée côté serveur + sceau ML-DSA-65 pour traçabilité judiciaire (RFC 3227 / DORA Art. 26).'
                : 'Server-computed SHA-256 digest + ML-DSA-65 PQC seal for forensic admissibility (RFC 3227 / DORA Art. 26).'}
            </p>
          </div>

          <div className="grid grid-cols-3 gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono">
            {(
              [
                { id: 'RED_TEAM', label: 'Red Team' },
                { id: 'PURPLE_TEAM', label: 'Purple Team' },
                { id: 'BLUE_TEAM', label: 'Blue Team' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTeam(item.id)}
                className={`py-1.5 rounded-md transition-colors whitespace-nowrap ${
                  team === item.id
                    ? item.id === 'RED_TEAM'
                      ? 'bg-rose-500/20 text-rose-200 border border-rose-500/40 font-semibold'
                      : item.id === 'PURPLE_TEAM'
                      ? 'bg-purple-500/20 text-purple-200 border border-purple-500/40 font-semibold'
                      : 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="space-y-1">
              <label className="text-slate-300 font-medium block">
                {isFr ? 'Client / Entité UE' : 'EU Client / Contracting Entity'}
              </label>
              <input
                type="text"
                value={clientOrganization}
                onChange={(e) => setClientOrganization(e.target.value)}
                placeholder="e.g. EuroClear Logistics GmbH"
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="space-y-1">
              <label className="text-slate-300 font-medium block">
                {isFr ? 'Pays & N° TVA Client' : 'Client Country & VAT ID'}
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={clientCountry}
                  onChange={(e) => setClientCountry(e.target.value.toUpperCase().slice(0, 2))}
                  placeholder="DE"
                  className="w-14 px-2 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-center text-slate-100"
                />
                <input
                  type="text"
                  value={clientVatNumber}
                  onChange={(e) => setClientVatNumber(e.target.value.toUpperCase())}
                  placeholder="DE123456789"
                  className="flex-1 px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100"
                />
              </div>
            </div>
            <div className="space-y-1">
              <label className="text-slate-300 font-medium block">
                {isFr ? 'Réf. Mandat / RoE' : 'RoE / Engagement Ref'}
              </label>
              <input
                type="text"
                value={engagementRef}
                onChange={(e) => setEngagementRef(e.target.value)}
                placeholder="ROE-TLPT-2026-02"
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100"
              />
            </div>
            <div className="space-y-1">
              <label className="text-slate-300 font-medium block">
                {isFr ? 'Honoraires HT (EUR)' : 'Net Engagement Fee (EUR)'}
              </label>
              <input
                type="number"
                min={100}
                step={50}
                value={feeEurHt}
                onChange={(e) => setFeeEurHt(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
              />
            </div>
          </div>

          <div className="space-y-1 text-xs">
            <label className="text-slate-300 font-medium block">
              {isFr ? 'Régime TVA Européen' : 'European VAT Regime'}
            </label>
            <select
              value={vatRegime}
              onChange={(e) => setVatRegime(e.target.value as 'EU_REVERSE_CHARGE_0' | 'FRANCE_VAT_20')}
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
            >
              <option value="FRANCE_VAT_20">
                {isFr
                  ? 'Client France — TVA 20 % (Art. 278 CGI)'
                  : 'Domestic France Client — 20% VAT (Art. 278 CGI)'}
              </option>
              <option value="EU_REVERSE_CHARGE_0">
                {isFr
                  ? 'Client UE B2B hors France — Autoliquidation 0 % (Dir. 2006/112/CE Art. 196)'
                  : 'Cross-Border EU B2B Client — 0% Reverse Charge (Dir. 2006/112/EC Art. 196)'}
              </option>
            </select>
          </div>

          <div className="space-y-1 text-xs">
            <label className="text-slate-300 font-medium block">
              {isFr
                ? 'Périmètre d’intervention & livrables (preuve de service rendu)'
                : 'Engagement scope & deliverables (proof of service rendered)'}
            </label>
            <textarea
              rows={2}
              value={scopeSummary}
              onChange={(e) => setScopeSummary(e.target.value)}
              placeholder={
                isFr
                  ? 'Ex. Simulation Red Team autorisée sur passerelles API/TLS, rapport de remédiation et session de restitution CISO.'
                  : 'e.g. Authorized Red Team exercise on API/TLS gateways, remediation report, and CISO executive debrief.'
              }
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="space-y-1 text-xs">
            <label className="text-slate-300 font-medium block">
              {isFr
                ? 'Artefacts de preuve référencés (PCAP, journaux eBPF, rapport PDF, captures)'
                : 'Referenced evidence artifacts (PCAP, eBPF logs, PDF report, captures)'}
            </label>
            <input
              type="text"
              value={artifactHashInput}
              onChange={(e) => setArtifactHashInput(e.target.value)}
              placeholder="e.g. capture_wireshark.pcapng + redteam_report_v1.pdf + signed_roe.pdf"
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100"
            />
          </div>

          <label className="flex items-start gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={roeAuthorized}
              onChange={(e) => setRoeAuthorized(e.target.checked)}
              className="mt-0.5 rounded border-slate-700 bg-slate-900"
            />
            <span>
              {isFr
                ? 'Je confirme détenir une autorisation écrite signée (Rules of Engagement / contrat de service) couvrant ce périmètre (Art. 323-1 C. pénal).'
                : 'I confirm holding signed written authorization (Rules of Engagement / service agreement) covering this engagement scope.'}
            </span>
          </label>

          {sealError && <div className="text-xs text-rose-400">{sealError}</div>}

          <button
            type="submit"
            disabled={isSealing}
            className="w-full px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center justify-center gap-1.5 disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>
              {isSealing
                ? isFr
                  ? 'Scellement SHA-256 en cours...'
                  : 'Sealing SHA-256 digest...'
                : isFr
                  ? 'Sceller la Preuve & Générer le Dossier de Facturation'
                  : 'Seal Evidence & Generate Billing Dossier'}
            </span>
          </button>
        </form>

        {/* Right: Multilingual EU Invoice + Evidentiary Dossier Live Preview */}
        <div className="xl:col-span-7 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
            <div>
              <div className="text-[11px] font-mono text-cyan-400">
                {tpl.label} · {tpl.countryHint}
              </div>
              <h3 className="text-sm font-bold text-slate-100">{tpl.invoiceTitle}</h3>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => handleExportEvidenceJson(selectedTrace)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>{isFr ? 'JSON Preuve' : 'Evidence JSON'}</span>
              </button>
              <button
                type="button"
                onClick={() => handleExportMultilingualInvoicePdf(selectedTrace)}
                className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>
                  {isFr
                    ? `Exporter Facture + Preuve PDF (${selectedLang.toUpperCase()})`
                    : `Export Invoice + Evidence PDF (${selectedLang.toUpperCase()})`}
                </span>
              </button>
            </div>
          </div>

          {/* Preview Body */}
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pb-3 border-b border-slate-800">
              <div className="space-y-1">
                <div className="text-[11px] font-mono text-slate-400">{tpl.supplierLabel}</div>
                <div className="font-semibold text-slate-100">
                  {supplierName ||
                    (isFr
                      ? `[À compléter — ${supplierLegalForm} dans l’onglet 3]`
                      : `[Pending — configure ${supplierLegalForm} in Tab 3]`)}
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  SIREN: {supplierSiren || (isFr ? 'Non renseigné' : 'Not set')} ·{' '}
                  {isFr ? 'TVA' : 'VAT'}: {supplierVat || (isFr ? 'Non renseigné' : 'Not set')}
                </div>
                <div className="text-[11px] text-slate-400">
                  {supplierRcs || (isFr ? 'RCS à renseigner' : 'Company registry pending')} ·{' '}
                  {supplierAddress || (isFr ? 'Siège social à renseigner' : 'Registered address pending')}
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-[11px] font-mono text-slate-400">{tpl.clientLabel}</div>
                <div className="font-semibold text-slate-100">{selectedTrace.clientOrganization}</div>
                <div className="text-[11px] font-mono text-slate-400">
                  {selectedTrace.clientCountry} · VAT: {selectedTrace.clientVatNumber || 'N/A'} · Ref: {selectedTrace.engagementRef}
                </div>
                <div className="text-[11px] text-cyan-300">{tpl.teamLabels[selectedTrace.team]}</div>
              </div>
            </div>

            {/* Financial Summary Line */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums">
              <div>
                <div className="text-[11px] text-slate-400">{tpl.amountHtLabel}</div>
                <div className="text-base font-bold text-slate-100">{selectedTrace.feeEurHt.toLocaleString()} €</div>
              </div>
              <div>
                <div className="text-[11px] text-slate-400">
                  {tpl.vatLabel} ({Math.round(activeTotals.vatRate * 100)} %)
                </div>
                <div className="text-base font-bold text-slate-200">{activeTotals.vatAmount.toLocaleString()} €</div>
              </div>
              <div>
                <div className="text-[11px] text-slate-400">{tpl.totalTtcLabel}</div>
                <div className="text-base font-bold text-emerald-400">{activeTotals.totalTtc.toLocaleString()} €</div>
              </div>
            </div>

            <div className="text-[11px] font-mono text-amber-300">
              {selectedTrace.vatRegime === 'EU_REVERSE_CHARGE_0' ? tpl.reverseChargeNote : tpl.domesticVatNote}
            </div>

            <div className="space-y-2.5 border-t border-slate-800 pt-3">
              <div>
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <Scale className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{tpl.legalTraceClauseTitle}</span>
                </div>
                <p className="text-slate-400 leading-relaxed mt-1">{tpl.legalTraceClauseBody}</p>
              </div>

              <div>
                <div className="font-semibold text-slate-200">{tpl.paymentTermsTitle}</div>
                <p className="text-slate-400 leading-relaxed mt-1">{tpl.paymentTermsBody}</p>
              </div>
            </div>

            {/* Cryptographic Chain of Custody Box */}
            <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-emerald-400 inline-flex items-center gap-1.5 font-semibold">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>
                    {isFr ? 'Trace scellée :' : 'Sealed trace:'} {selectedTrace.traceId}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => handleCopyDigest(selectedTrace)}
                  className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
                >
                  {copiedId === selectedTrace.traceId ? (
                    <Check className="w-3 h-3 text-emerald-400" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>
                    {copiedId === selectedTrace.traceId
                      ? isFr
                        ? 'Copié'
                        : 'Copied'
                      : isFr
                        ? 'Copier empreinte'
                        : 'Copy digest'}
                  </span>
                </button>
              </div>
              <div className="text-slate-300 break-all">SHA-256: {selectedTrace.sha256Digest}</div>
              <div className="text-slate-400 break-all">
                PQC Seal: {selectedTrace.pqcSeal} · UTC: {selectedTrace.sealedAtUtc}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Registry Table of Sealed Red / Purple / Blue Documentary Traces */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <span>
              {isFr
                ? `Registre des Preuves Documentaires & Prestations Scellées (${traces.length})`
                : `Sealed Documentary Evidence & Engagements Registry (${traces.length})`}
            </span>
          </h3>
          <span className="text-[11px] font-mono text-slate-400">
            {isFr
              ? 'Cliquez une ligne pour prévisualiser & exporter la facture UE dans les 8 langues'
              : 'Click any row to preview & export the EU invoice across all 8 languages'}
          </span>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-lg">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 font-mono">
                <th className="py-2.5 px-3">{isFr ? 'ID Trace' : 'Trace ID'}</th>
                <th className="py-2.5 px-3">{isFr ? 'Équipe' : 'Team'}</th>
                <th className="py-2.5 px-3">{isFr ? 'Client & Pays' : 'Client & Country'}</th>
                <th className="py-2.5 px-3">{isFr ? 'Réf. RoE & Périmètre' : 'RoE Ref & Scope'}</th>
                <th className="py-2.5 px-3 text-right">{isFr ? 'Montant HT' : 'Net Amount'}</th>
                <th className="py-2.5 px-3">{isFr ? 'Empreinte SHA-256' : 'SHA-256 Digest'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {traces.map((rec) => {
                const isSelected = rec.traceId === selectedTrace.traceId;
                return (
                  <tr
                    key={rec.traceId}
                    onClick={() => setSelectedTraceId(rec.traceId)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/30' : 'hover:bg-slate-950/60'
                    }`}
                  >
                    <td className="py-2.5 px-3 font-mono text-cyan-300 whitespace-nowrap">{rec.traceId}</td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      <span
                        className={
                          rec.team === 'RED_TEAM'
                            ? 'text-rose-400'
                            : rec.team === 'PURPLE_TEAM'
                            ? 'text-purple-300'
                            : 'text-sky-400'
                        }
                      >
                        {rec.team.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="text-slate-100 font-medium">{rec.clientOrganization}</div>
                      <div className="text-[11px] font-mono text-slate-400">
                        {rec.clientCountry} · {rec.vatRegime === 'EU_REVERSE_CHARGE_0' ? 'UE Autoliq. 0%' : 'FR TVA 20%'}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 max-w-sm">
                      <div className="font-mono text-[11px] text-slate-400">{rec.engagementRef}</div>
                      <div className="text-slate-300 truncate">{rec.scopeSummary}</div>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-emerald-400 whitespace-nowrap">
                      {rec.feeEurHt.toLocaleString()} €
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {rec.sha256Digest.slice(0, 16)}...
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
