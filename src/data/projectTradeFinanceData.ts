export interface FinanceVehicleSpec {
  id: string;
  indexLabel: string;
  title: string;
  category:
    | 'Infrastructure Project Finance'
    | 'Short-Term Trade Finance'
    | 'Government-Backed Energy Loan';
  facilitySize: string;
  tenor: string;
  targetDscrOrYield: string;
  targetDscrOrYieldLabel: string;
  targetIrr: string;
  jurisdiction: string;
  thesis: string;
  assetCollateral: string;
  covenantStandards: string[];
  capitalStack: {
    tranche: string;
    sharePct: number;
    pricingBand: string;
    providerArchetype: string;
  }[];
  cyberBankabilityImpact: string;
}

export const PROJECT_TRADE_FINANCE_VEHICLES: FinanceVehicleSpec[] = [
  {
    id: 'spv-green-dc',
    indexLabel: '01',
    title: 'European Low-Energy Data Center Fund',
    category: 'Infrastructure Project Finance',
    facilitySize: '€45M',
    tenor: '12 Years (Amortizing Loan)',
    targetDscrOrYield: '1.42x Min',
    targetDscrOrYieldLabel: 'Cash-Flow Coverage Ratio',
    targetIrr: '14.5% – 16.8%',
    jurisdiction: 'France · European Green Standards · Paris & Lyon',
    thesis:
      'Ring-fenced project company funding water-cooled European data centers that cut electricity waste and lock in multi-year hosting contracts with banks, utilities, and public agencies.',
    assetCollateral:
      'First-priority claim on physical server facilities, long-term enterprise hosting contracts, and certified European cloud subscription revenue.',
    covenantStandards: [
      'Equator Principles (Environmental & Social Risk)',
      'European Green Financing Taxonomy',
      'French Sovereign Cloud Standard (SecNumCloud)',
      'European Energy Efficiency Rules',
    ],
    capitalStack: [
      {
        tranche: 'Senior Secured Project Debt',
        sharePct: 60,
        pricingBand: 'EURIBOR + 2.45%',
        providerArchetype: 'Commercial Infrastructure Banks & Debt Funds',
      },
      {
        tranche: 'Green & Development Bank Debt',
        sharePct: 20,
        pricingBand: 'EURIBOR + 4.10%',
        providerArchetype: 'European Development Banks & Climate Funds',
      },
      {
        tranche: 'Sponsor & Institutional Equity',
        sharePct: 20,
        pricingBand: '14.5%–16.8% Target Return',
        providerArchetype: 'Infrastructure Funds, Family Offices & Co-Investors',
      },
    ],
    cyberBankabilityImpact:
      'Continuous automated cyber defense and tamper-proof audit logs reduce downtime risk, lower lender safety reserves, and help secure better insurance pricing.',
  },
  {
    id: 'trade-maritime-facility',
    indexLabel: '02',
    title: 'Maritime Port & Cross-Border Trade Credit Line',
    category: 'Short-Term Trade Finance',
    facilitySize: '€30M',
    tenor: 'Revolving 90–180 Day Trade Cycles',
    targetDscrOrYield: '9.2% – 11.4%',
    targetDscrOrYieldLabel: 'Target Net Annual Yield',
    targetIrr: 'Self-Liquidating',
    jurisdiction: 'European Union · Marseille & Le Havre · Atlantic Lanes',
    thesis:
      'Short-duration working-capital credit facility financing verified export invoices, bank letters of credit, and digital shipping titles across cyber-protected maritime ports.',
    assetCollateral:
      'Bank-backed Letters of Credit, credit-insured trade receivables (up to 85% credit insurance coverage), and tamper-proof digital cargo custody records.',
    covenantStandards: [
      'International Trade Credit Rules (ICC UCP 600)',
      'Digital Bill of Lading Standards',
      'Basel Bank Capital Rules for Trade',
      'European Maritime Security Law',
    ],
    capitalStack: [
      {
        tranche: 'Senior Revolving Trade Credit Line',
        sharePct: 70,
        pricingBand: 'EURIBOR + 1.95%',
        providerArchetype: 'Global Trade Finance Banks & Credit Insurers',
      },
      {
        tranche: 'Mezzanine Trade Receivables Note',
        sharePct: 18,
        pricingBand: '9.8% Fixed / Floating',
        providerArchetype: 'Private Credit & Trade Finance Asset Managers',
      },
      {
        tranche: 'First-Loss Sponsor Equity Buffer',
        sharePct: 12,
        pricingBand: 'Aligned First-Loss Reserve',
        providerArchetype: 'Originator & Strategic Port Partners',
      },
    ],
    cyberBankabilityImpact:
      'Digitally signed cargo records and automated port cyber protection prevent fake shipping documents, invoice fraud, and costly ransomware port shutdowns.',
  },
  {
    id: 'eca-energy-grid',
    indexLabel: '03',
    title: 'Power Grid & Industrial Equipment Upgrade Program',
    category: 'Government-Backed Energy Loan',
    facilitySize: '€60M',
    tenor: '10 Years (Export-Credit Backed)',
    targetDscrOrYield: '1.38x Min',
    targetDscrOrYieldLabel: 'Cash-Flow Coverage Ratio',
    targetIrr: '12.8% – 15.1%',
    jurisdiction: 'Pan-European & OECD Export Corridors',
    thesis:
      'Government-guaranteed export credit and project debt funding physical network protection and modern security upgrades for regional electricity grids and industrial operators.',
    assetCollateral:
      'Government export-credit guarantee covering up to 85% of political and commercial default risk, regulated utility fee streams, and ring-fenced escrow accounts.',
    covenantStandards: [
      'OECD Export Credit Guidelines',
      'European Financial Resilience Law (DORA)',
      'Industrial Power Grid Safety Standards',
      'Modern Quantum-Safe Encryption Standards',
    ],
    capitalStack: [
      {
        tranche: 'Government-Guaranteed Buyer Credit',
        sharePct: 65,
        pricingBand: 'EURIBOR + 1.40%',
        providerArchetype: 'National Export Credit Agencies (Bpifrance / Euler Hermes / SACE)',
      },
      {
        tranche: 'Commercial Capex & Working Capital',
        sharePct: 20,
        pricingBand: 'EURIBOR + 2.85%',
        providerArchetype: 'Commercial Infrastructure Lenders',
      },
      {
        tranche: 'Strategic & Institutional Equity',
        sharePct: 15,
        pricingBand: '12.8%–15.1% Target Return',
        providerArchetype: 'Energy Transition Funds & Pension Co-Investors',
      },
    ],
    cyberBankabilityImpact:
      'Automated daily threat checks and rapid isolation of faulty industrial equipment protect regulated utility availability payments from costly cyber outages.',
  },
];

export interface InvestorBankabilityPillar {
  index: string;
  title: string;
  outcome: string;
  metric: string;
}

export const INVESTOR_BANKABILITY_PILLARS: InvestorBankabilityPillar[] = [
  {
    index: '01',
    title: 'Stronger Cash-Flow Coverage for Lenders',
    outcome:
      'Ring-fenced project cash flows backed by automated legal compliance and continuous uptime protection, helping satisfy credit-committee lending rules.',
    metric: '1.38x – 1.42x Target Debt Coverage',
  },
  {
    index: '02',
    title: 'Fraud-Resistant Trade Finance Cycles',
    outcome:
      'Cryptographically signed digital records protect letters of credit, shipping titles, and short-term receivables against forgery and port disruption.',
    metric: '90 – 180 Day Self-Liquidating Cycles',
  },
  {
    index: '03',
    title: 'Lower Borrowing Costs via Green & Export Guarantees',
    outcome:
      'Water-cooled facilities that cut electricity use by over 25% qualify infrastructure loans for lower-cost green debt and up to 85% government export credit cover.',
    metric: 'Up to 85% Export Credit Cover',
  },
  {
    index: '04',
    title: 'Honest Numbers & Open Diligence',
    outcome:
      'Zero inflated revenue claims or invented client lists. Investors and risk teams can inspect live unit economics, security test results, and cash-flow models directly.',
    metric: '100% Transparent Diligence Room',
  },
];
