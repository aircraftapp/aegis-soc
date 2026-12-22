import React, { useEffect, useMemo, useState } from 'react';
import { useI18n } from '../i18n/translations';
import {
  BarChart3,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileSpreadsheet,
  FileText,
  Server,
  Sliders,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

type StackTab = 'expertise' | 'referentiel_produits' | 'documentation' | 'reporting';
type ProficiencyKey = 'expert' | 'practitioner' | 'foundations';
type LifecycleKey = 'validated' | 'migration' | 'watch';
type DocTemplateType = 'DAT' | 'LLD_FW_F5' | 'DEX_HA' | 'LLD_DC_LAN';

interface VendorExpertiseItem {
  id: string;
  categoryFr: string;
  categoryEn: string;
  vendor: string;
  levelKey: ProficiencyKey;
  levelScore: number;
  accentColor: string;
  scopeSummaryFr: string;
  scopeSummaryEn: string;
  keyCapabilitiesFr: string[];
  keyCapabilitiesEn: string[];
  productionSnippetTitleFr: string;
  productionSnippetTitleEn: string;
  productionSnippet: string;
}

interface ProductReferentielRow {
  id: string;
  domain: 'Firewall' | 'Load Balancing' | 'LAN Datacenter';
  vendor: string;
  modelSeries: string;
  goldenVersion: string;
  previousSupported: string;
  eolDate: string;
  compliancePct: number;
  activeUnits: number;
  statusKey: LifecycleKey;
  hardeningRef: string;
}

const VENDOR_EXPERTISE_ITEMS: VendorExpertiseItem[] = [
  {
    id: 'palo_alto',
    categoryFr: 'Firewall · Sécurité Périmétrique',
    categoryEn: 'Firewall · Perimeter Security',
    vendor: 'Palo Alto Networks (PAN-OS / Panorama)',
    levelKey: 'expert',
    levelScore: 98,
    accentColor: '#f43f5e',
    scopeSummaryFr:
      'Architecture, déploiement HA Active/Passive, gestion centralisée Panorama (Device Groups & Templates), App-ID, User-ID, déchiffrement TLS 1.3, GlobalProtect et durcissement ANSSI/CIS.',
    scopeSummaryEn:
      'Architecture, Active/Passive HA deployment, centralized Panorama management (Device Groups & Templates), App-ID, User-ID, TLS 1.3 decryption, GlobalProtect, and ANSSI/CIS hardening.',
    keyCapabilitiesFr: [
      'Panorama multi-clusters (Templates, Stacks, Pre/Post Rules, RBAC délégué)',
      'Segmentation Zones / Virtual Routers / BGP-OSPF avec BFD et ECMP',
      'Profils Threat Prevention (IPS, WildFire, DNS Security, URL Filtering) & Zone Protection',
      'Inspection TLS 1.3 Inbound/Forward Proxy avec politiques d’exemption conformes RGPD',
    ],
    keyCapabilitiesEn: [
      'Multi-cluster Panorama governance (Templates, Stacks, Pre/Post Rules, delegated RBAC)',
      'Zone / Virtual Router segmentation with BGP/OSPF, BFD, and ECMP failover',
      'Threat Prevention profiles (IPS, WildFire, DNS Security, URL Filtering) & Zone Protection',
      'Inbound/Forward Proxy TLS 1.3 inspection with GDPR-compliant privacy bypass policies',
    ],
    productionSnippetTitleFr: 'PAN-OS CLI · HA, BGP BFD & Profil Zone Protection',
    productionSnippetTitleEn: 'PAN-OS CLI · HA, BGP BFD & Zone Protection Profile',
    productionSnippet: `set deviceconfig high-availability group 1 mode active-passive passive-link-state auto
set network profiles zone-protection-profile ZPP-EDGE flood syn red activate-rate 4000 maximum-rate 12000
set network virtual-router VR-CORE protocol bgp enable yes router-id 10.255.0.1 local-as 65100
set network virtual-router VR-CORE protocol bgp peer-group PG-SPINE peer ARISTA-SP1 bfd profile BFD-150MS
set rulebase security rules ALLOW-APP-TLS from DMZ-EXT to APP-PROD application [ ssl web-browsing ] action allow profile-setting group PG-STRICT-IPS log-end yes`,
  },
  {
    id: 'fortinet',
    categoryFr: 'Firewall · NGFW & SD-WAN',
    categoryEn: 'Firewall · NGFW & SD-WAN',
    vendor: 'Fortinet (FortiGate / FortiManager / VDOM)',
    levelKey: 'expert',
    levelScore: 97,
    accentColor: '#fb7185',
    scopeSummaryFr:
      'Architectures multi-VDOM haute disponibilité FGCP/FGSP, pilotage FortiManager & FortiAnalyzer, SD-WAN applicatif multi-liens, IPSec IKEv2 et filtrage L7 haute densité.',
    scopeSummaryEn:
      'High-availability multi-VDOM FGCP/FGSP architectures, FortiManager & FortiAnalyzer orchestration, application-aware SD-WAN, IKEv2 IPsec, and high-density L7 filtering.',
    keyCapabilitiesFr: [
      'Conception multi-VDOM (Root/Mgmt, Edge-WAN, DC-Core, OT-DMZ) & liens inter-VDOM',
      'Haute disponibilité FGCP Active-Passive / Active-Active avec session-pickup',
      'FortiManager ADOM, Policy Packages, Scripting CLI et audit de dérive',
      'SD-WAN Performance SLA + Routage dynamique BGP/OSPF sur tunnels ADVPN',
    ],
    keyCapabilitiesEn: [
      'Multi-VDOM architecture (Root/Mgmt, Edge-WAN, DC-Core, OT-DMZ) & inter-VDOM links',
      'FGCP Active-Passive / Active-Active high availability with stateful session-pickup',
      'FortiManager ADOMs, Policy Packages, CLI scripting, and configuration drift auditing',
      'SD-WAN Performance SLAs with dynamic BGP/OSPF routing over ADVPN tunnels',
    ],
    productionSnippetTitleFr: 'FortiOS CLI · HA FGCP, VDOM & Politique NGFW Stricte',
    productionSnippetTitleEn: 'FortiOS CLI · FGCP HA, VDOM & Strict NGFW Policy',
    productionSnippet: `config system ha
    set group-name "DC-FGCP-CL01"
    set mode a-p
    set hbdev "port15" 100 "port16" 50
    set session-pickup enable
    set override disable
end
config firewall policy
    edit 101
        set name "DMZ-TO-APP-HTTPS"
        set srcintf "dmz-f5"
        set dstintf "vlan-app-prod"
        set action accept
        set utm-status enable
        set ips-sensor "ANSSI-STRICT-IPS"
        set ssl-ssh-profile "deep-inspection"
        set logtraffic all
    next
end`,
  },
  {
    id: 'checkpoint',
    categoryFr: 'Firewall · Sécurité Entreprise',
    categoryEn: 'Firewall · Enterprise Security',
    vendor: 'Check Point (Quantum R81.20+ / SmartConsole / VSX)',
    levelKey: 'expert',
    levelScore: 96,
    accentColor: '#ec4899',
    scopeSummaryFr:
      'Administration experte Management Multi-Domain (MDS), ClusterXL, virtualisation VSX, Maestro Hyperscale, politique unifiée R81.20+ et optimisation SecureXL/CoreXL.',
    scopeSummaryEn:
      'Expert administration of Multi-Domain Security Management (MDS), ClusterXL, VSX virtualization, Maestro Hyperscale, R81.20+ unified policies, and SecureXL/CoreXL tuning.',
    keyCapabilitiesFr: [
      'Architecture Multi-Domain Security Management (MDS/CMA) & HA Management',
      'ClusterXL High Availability / Load Sharing, VSX & Maestro Orchestrator',
      'Unified Access Control, IPS, Anti-Bot, Anti-Virus, HTTPS Inspection',
      'Troubleshooting avancé : fw monitor, cppcap, cphaprob, fwaccel stats',
    ],
    keyCapabilitiesEn: [
      'Multi-Domain Security Management (MDS/CMA) & HA Management servers',
      'ClusterXL High Availability / Load Sharing, VSX, and Maestro Orchestrator',
      'Unified Access Control, IPS, Anti-Bot, Anti-Virus, and HTTPS Inspection',
      'Deep packet diagnostics: fw monitor, cppcap, cphaprob, fwaccel stats',
    ],
    productionSnippetTitleFr: 'Check Point Gaia / Clish & Diagnostics ClusterXL',
    productionSnippetTitleEn: 'Check Point Gaia / Clish & ClusterXL Diagnostics',
    productionSnippet: `# ClusterXL, SecureXL & Gaia BGP Verification
cphaprob state
cphaprob -a if
fwaccel stats -s
clish -c "set bgp external remote-as 65100 on"
clish -c "set bgp external remote-as 65100 peer 10.255.10.1 on"
clish -c "set route-redistribution to bgp-as 65100 from static-route all on"`,
  },
  {
    id: 'f5_bigip',
    categoryFr: 'Load Balancing & ADC / WAF',
    categoryEn: 'Load Balancing & ADC / WAF',
    vendor: 'F5 BIG-IP (LTM, DNS/GTM, AWAF/ASM, APM)',
    levelKey: 'expert',
    levelScore: 98,
    accentColor: '#22d3ee',
    scopeSummaryFr:
      'Ingénierie ADC/WAF niveau expert : répartition L4/L7 LTM, GSLB multi-datacenter DNS/GTM, protection applicative AWAF (OWASP), iRules TCL avancées, offload TLS 1.3 et HA Device Service Clustering.',
    scopeSummaryEn:
      'Expert ADC/WAF engineering: L4/L7 LTM traffic delivery, multi-datacenter DNS/GTM GSLB, AWAF (OWASP) application security, advanced TCL iRules, TLS 1.3 offload, and DSC HA clustering.',
    keyCapabilitiesFr: [
      'LTM Virtual Servers, Pools, Health Monitors personnalisés, OneConnect, SNAT Automap/Pools',
      'AWAF / ASM : politiques sécurité applicative, anti-bot, mitigation DDoS L7',
      'DNS / GTM : équilibrage global multi-sites Actif/Actif et bascule PRA automatisée',
      'Développement et optimisation d’iRules TCL (routage HTTP, headers sécurité HSTS/CSP, persistance)',
    ],
    keyCapabilitiesEn: [
      'LTM Virtual Servers, Pools, custom Health Monitors, OneConnect, and SNAT Pools',
      'AWAF / ASM application security policies, bot defense, and L7 DDoS mitigation',
      'DNS / GTM active-active global server load balancing and automated DR failover',
      'Custom TCL iRules development (HTTP routing, HSTS/CSP security headers, persistence)',
    ],
    productionSnippetTitleFr: 'F5 BIG-IP TMSH & iRule En-têtes Sécurité',
    productionSnippetTitleEn: 'F5 BIG-IP TMSH & Security Headers iRule',
    productionSnippet: `tmsh create ltm pool POOL_APP_PROD_443 monitor https_strict load-balancing-mode least-connections-member members add { 10.40.10.11:443 10.40.10.12:443 }
tmsh create ltm virtual VS_APP_PROD_443 destination 198.51.100.44:443 ip-protocol tcp profiles add { tcp http clientssl-tls13-strict serverssl-strict } pool POOL_APP_PROD_443 rules { IRULE_SEC_HEADERS }

# TCL iRule · Security Headers & HTTP Hardening
when HTTP_RESPONSE {
    HTTP::header replace "Strict-Transport-Security" "max-age=31536000; includeSubDomains"
    HTTP::header replace "X-Frame-Options" "DENY"
    HTTP::header replace "X-Content-Type-Options" "nosniff"
}`,
  },
  {
    id: 'cisco_lan_dc',
    categoryFr: 'Architecture LAN Datacenter · Switching & Routing',
    categoryEn: 'Datacenter LAN Architecture · Switching & Routing',
    vendor: 'Cisco Datacenter (Nexus NX-OS, vPC, OSPF & BGP)',
    levelKey: 'practitioner',
    levelScore: 84,
    accentColor: '#38bdf8',
    scopeSummaryFr:
      'Conception et exploitation LAN datacenter Cisco Nexus : domaines vPC (Peer-Link / Keepalive), segmentation VLAN/VRF, routage dynamique OSPF multi-aires et eBGP/iBGP vers les cœurs et pare-feux.',
    scopeSummaryEn:
      'Hands-on Cisco Nexus datacenter LAN design and operations: vPC domains (Peer-Link / Keepalive), VLAN/VRF segmentation, multi-area OSPF, and eBGP/iBGP peering with core routers and firewalls.',
    keyCapabilitiesFr: [
      'Switching Nexus NX-OS : vPC, Port-Channels LACP, Spanning-Tree RPVST+ sécurisé (BPDU Guard)',
      'Segmentation VRF Lite (DMZ, Prod, Hors-Bande Management, Interco FW)',
      'Routage OSPF (aires stub/NSSA, authentification MD5/SHA, BFD) & BGP (Route-Maps, Prefix-Lists, Local-Pref)',
      'Intégration directe des clusters Palo Alto, Fortinet, Check Point et F5 sur les paires Leaf',
    ],
    keyCapabilitiesEn: [
      'Nexus NX-OS switching: vPC, LACP Port-Channels, hardened RPVST+ (BPDU/Root Guard)',
      'VRF Lite segmentation (DMZ, Production, Out-of-Band Management, Firewall transit)',
      'OSPF (stub/NSSA areas, MD5/SHA auth, BFD) & BGP (Route-Maps, Prefix-Lists, Local-Pref)',
      'Direct L2/L3 attachment of Palo Alto, Fortinet, Check Point, and F5 clusters onto Leaf pairs',
    ],
    productionSnippetTitleFr: 'Cisco NX-OS · Domaine vPC, OSPF & Peering BGP',
    productionSnippetTitleEn: 'Cisco NX-OS · vPC Domain, OSPF & BGP Peering',
    productionSnippet: `feature vpc
feature lacp
feature ospf
feature bgp
vpc domain 10
  peer-switch
  role priority 4096
  peer-keepalive destination 10.254.0.2 source 10.254.0.1 vrf management
  auto-recovery
router ospf UNDERLAY
  router-id 10.255.1.11
router bgp 65110
  neighbor 10.255.0.1 remote-as 65100
    address-family ipv4 unicast
      route-map RM-DC-OUT out`,
  },
  {
    id: 'arista_lan_dc',
    categoryFr: 'Architecture LAN Datacenter · Spine-Leaf',
    categoryEn: 'Datacenter LAN Architecture · Spine-Leaf',
    vendor: 'Arista Networks (EOS, MLAG, Spine-Leaf, OSPF/BGP)',
    levelKey: 'practitioner',
    levelScore: 82,
    accentColor: '#34d399',
    scopeSummaryFr:
      'Architecture datacenter Spine-Leaf Arista EOS : paires MLAG, ECMP sur underlay BGP/OSPF, automatisation CloudVision (CVP) et télémétrie streaming gNMI.',
    scopeSummaryEn:
      'Hands-on Arista EOS Spine-Leaf datacenter fabric: MLAG leaf pairs, ECMP over BGP/OSPF underlay, CloudVision Portal (CVP) automation, and gNMI streaming telemetry.',
    keyCapabilitiesFr: [
      'Configuration MLAG (Peer-Link, VLAN 4094, dual-primary detection) sur paires Leaf',
      'Underlay routé L3 Spine-Leaf avec eBGP / ECMP et BFD sub-seconde',
      'Gestion des configurations EOS, Rollback, Diff et supervision CloudVision',
      'Raccordement serveurs, clusters virtualisés et appliances sécurité L4–L7',
    ],
    keyCapabilitiesEn: [
      'MLAG configuration (Peer-Link, VLAN 4094, dual-primary detection) across Leaf pairs',
      'Routed L3 Spine-Leaf underlay using eBGP / ECMP with sub-second BFD timers',
      'EOS configuration lifecycle, atomic rollback, diff validation, and CloudVision monitoring',
      'Server, hypervisor cluster, and L4–L7 security appliance leaf attachment',
    ],
    productionSnippetTitleFr: 'Arista EOS · Paire Leaf MLAG & Underlay eBGP Spine',
    productionSnippetTitleEn: 'Arista EOS · MLAG Leaf Pair & eBGP Spine Underlay',
    productionSnippet: `vlan 4094
   trunk group MLAGPEER
interface Vlan4094
   ip address 10.254.254.1/30
mlag configuration
   domain-id LEAF-PAIR-01
   local-interface Vlan4094
   peer-address 10.254.254.2
   peer-link Port-Channel1000
router bgp 65201
   router-id 10.255.2.1
   maximum-paths 4 ecmp 4
   neighbor SPINE-PEERS peer group
   neighbor SPINE-PEERS bfd`,
  },
  {
    id: 'vxlan_evpn',
    categoryFr: 'Architecture LAN Datacenter · Overlay Fabric',
    categoryEn: 'Datacenter LAN Architecture · Overlay Fabric',
    vendor: 'VXLAN / MP-BGP EVPN (Fabric Overlay)',
    levelKey: 'foundations',
    levelScore: 68,
    accentColor: '#a78bfa',
    scopeSummaryFr:
      'Compréhension des principes d’overlay datacenter VXLAN avec plan de contrôle MP-BGP EVPN : encapsulation MAC-in-UDP (VTEP / VNI), Anycast Gateway distribué et isolation multi-tenant L2/L3.',
    scopeSummaryEn:
      'Working knowledge of VXLAN datacenter overlays with MP-BGP EVPN control plane: MAC-in-UDP encapsulation (VTEP / VNI), Distributed Anycast Gateway, and multi-tenant L2/L3 isolation.',
    keyCapabilitiesFr: [
      'Principes VTEP (Virtual Tunnel End Point), L2 VNI (extension VLAN) & L3 VNI (routage inter-VRF)',
      'Plan de contrôle MP-BGP EVPN : Routes Type-2 (MAC/IP) et Type-5 (Préfixes IP) réduisant le flooding BUM',
      'Distributed Anycast Gateway pour mobilité VM/conteneurs entre racks Leaf',
      'Compréhension des Route Distinguisher (RD), Route Target (RT) et insertion de pare-feux en Service Leaf',
    ],
    keyCapabilitiesEn: [
      'Core VTEP (Virtual Tunnel End Point), L2 VNI (VLAN stretch), and L3 VNI (inter-VRF routing) concepts',
      'MP-BGP EVPN control plane: Type-2 (MAC/IP) and Type-5 (IP prefix) routes minimizing BUM flooding',
      'Distributed Anycast Gateway enabling seamless VM/container mobility across Leaf racks',
      'Route Distinguisher (RD), Route Target (RT), and Service Leaf firewall insertion patterns',
    ],
    productionSnippetTitleFr: 'VXLAN / EVPN · Modèle Conceptuel VTEP & MP-BGP EVPN',
    productionSnippetTitleEn: 'VXLAN / EVPN · Conceptual VTEP & MP-BGP EVPN Model',
    productionSnippet: `! VXLAN / EVPN Fabric Baseline (Cisco NX-OS / Arista EOS)
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 100 vni 10100      ! L2 VNI (Application Segment)
   vxlan vrf PROD vni 50001      ! L3 VNI (Symmetric IRB Routing)
router bgp 65201
   address-family evpn
      neighbor SPINE-EVPN activate  ! Type-2 (MAC/IP) & Type-5 (Subnet) Routes`,
  },
];

const INITIAL_PRODUCT_REFERENTIEL: ProductReferentielRow[] = [
  {
    id: 'ref-pa',
    domain: 'Firewall',
    vendor: 'Palo Alto Networks',
    modelSeries: 'PA-5420 / PA-3440 + Panorama M-600',
    goldenVersion: 'PAN-OS 11.1.4-h7 (Preferred)',
    previousSupported: 'PAN-OS 10.2.10-h9',
    eolDate: '2029-11-01',
    compliancePct: 96,
    activeUnits: 28,
    statusKey: 'validated',
    hardeningRef: 'STD-FW-PA-v3.4 · ANSSI / CIS L2',
  },
  {
    id: 'ref-ftnt',
    domain: 'Firewall',
    vendor: 'Fortinet',
    modelSeries: 'FortiGate 1800F / 600F + FortiManager',
    goldenVersion: 'FortiOS 7.4.6 Mature',
    previousSupported: 'FortiOS 7.2.10 Mature',
    eolDate: '2028-09-15',
    compliancePct: 94,
    activeUnits: 42,
    statusKey: 'validated',
    hardeningRef: 'STD-FW-FTNT-v2.9 · Multi-VDOM',
  },
  {
    id: 'ref-cp',
    domain: 'Firewall',
    vendor: 'Check Point',
    modelSeries: 'Quantum 16600 / 9400 + Smart-1 MDS',
    goldenVersion: 'R81.20 JHF Take 84',
    previousSupported: 'R81.10 JHF Take 152',
    eolDate: '2028-06-30',
    compliancePct: 91,
    activeUnits: 18,
    statusKey: 'migration',
    hardeningRef: 'STD-FW-CP-v4.1 · ClusterXL / VSX',
  },
  {
    id: 'ref-f5',
    domain: 'Load Balancing',
    vendor: 'F5 Networks',
    modelSeries: 'BIG-IP r5900 / VELOS (LTM, AWAF, DNS)',
    goldenVersion: 'TMOS 17.1.2.1 + F5OS-A 1.8',
    previousSupported: 'TMOS 15.1.10.5',
    eolDate: '2029-03-31',
    compliancePct: 97,
    activeUnits: 24,
    statusKey: 'validated',
    hardeningRef: 'STD-ADC-F5-v3.2 · TLS 1.3 + AWAF',
  },
  {
    id: 'ref-cisco',
    domain: 'LAN Datacenter',
    vendor: 'Cisco',
    modelSeries: 'Nexus 93180YC-FX3 / 9336C-FX2',
    goldenVersion: 'NX-OS 10.3(6)M Recommended',
    previousSupported: 'NX-OS 10.2(8)M',
    eolDate: '2029-12-31',
    compliancePct: 93,
    activeUnits: 36,
    statusKey: 'validated',
    hardeningRef: 'STD-DC-CSCO-v2.5 · vPC + OSPF/BGP',
  },
  {
    id: 'ref-arista',
    domain: 'LAN Datacenter',
    vendor: 'Arista Networks',
    modelSeries: '7050X3 / 7280R3 + CloudVision CVP',
    goldenVersion: 'EOS 4.31.4M + EVPN Ready',
    previousSupported: 'EOS 4.29.8M',
    eolDate: '2030-04-30',
    compliancePct: 95,
    activeUnits: 22,
    statusKey: 'validated',
    hardeningRef: 'STD-DC-ARST-v2.1 · MLAG + Spine-Leaf',
  },
];

const MONTHLY_REPORTING_DATA = [
  { monthFr: 'Juil', monthEn: 'Jul', conformiteRef: 86, docsAJour: 82, anomaliesResolues: 19 },
  { monthFr: 'Août', monthEn: 'Aug', conformiteRef: 89, docsAJour: 86, anomaliesResolues: 24 },
  { monthFr: 'Sept', monthEn: 'Sep', conformiteRef: 91, docsAJour: 90, anomaliesResolues: 28 },
  { monthFr: 'Oct', monthEn: 'Oct', conformiteRef: 93, docsAJour: 93, anomaliesResolues: 31 },
  { monthFr: 'Nov', monthEn: 'Nov', conformiteRef: 94, docsAJour: 96, anomaliesResolues: 35 },
  { monthFr: 'Déc', monthEn: 'Dec', conformiteRef: 95, docsAJour: 98, anomaliesResolues: 38 },
];

const DEFAULT_PROJECT_FR = 'Refonte Socle Périmétrique & Datacenter Core FR';
const DEFAULT_PROJECT_EN = 'Perimeter Firewall & Core Datacenter Modernization';
const DEFAULT_ENTITY_FR = 'Direction Infrastructure & Sécurité · Datacenter Paris / Toulouse';
const DEFAULT_ENTITY_EN = 'Infrastructure & Security Directorate · Paris / Toulouse Datacenter';

export const EnterpriseNetworkSecurityStackConsole: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [activeTab, setActiveTab] = useState<StackTab>('expertise');
  const [selectedVendorId, setSelectedVendorId] = useState<string>(VENDOR_EXPERTISE_ITEMS[0].id);
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  // Referentiel state
  const [domainFilter, setDomainFilter] = useState<'ALL' | 'Firewall' | 'Load Balancing' | 'LAN Datacenter'>('ALL');
  const [referentielRows, setReferentielRows] = useState<ProductReferentielRow[]>(INITIAL_PRODUCT_REFERENTIEL);
  const [exportFeedback, setExportFeedback] = useState<string | null>(null);

  // Documentation generator state
  const [docTemplate, setDocTemplate] = useState<DocTemplateType>('DAT');
  const [docProjectName, setDocProjectName] = useState<string>(isFr ? DEFAULT_PROJECT_FR : DEFAULT_PROJECT_EN);
  const [docClientEntity, setDocClientEntity] = useState<string>(isFr ? DEFAULT_ENTITY_FR : DEFAULT_ENTITY_EN);
  const [copiedDoc, setCopiedDoc] = useState(false);

  useEffect(() => {
    setDocProjectName((curr) => {
      if (curr === DEFAULT_PROJECT_FR || curr === DEFAULT_PROJECT_EN) {
        return isFr ? DEFAULT_PROJECT_FR : DEFAULT_PROJECT_EN;
      }
      return curr;
    });
    setDocClientEntity((curr) => {
      if (curr === DEFAULT_ENTITY_FR || curr === DEFAULT_ENTITY_EN) {
        return isFr ? DEFAULT_ENTITY_FR : DEFAULT_ENTITY_EN;
      }
      return curr;
    });
  }, [isFr]);

  const getLevelLabel = (key: ProficiencyKey): string => {
    if (key === 'expert') return isFr ? 'Niveau Expert' : 'Expert Level';
    if (key === 'practitioner') return isFr ? 'Pratique' : 'Hands-On Practitioner';
    return isFr ? 'Notions' : 'Working Knowledge';
  };

  const getStatusLabel = (key: LifecycleKey): string => {
    if (key === 'validated') return isFr ? 'Standard Validé' : 'Validated Standard';
    if (key === 'migration') return isFr ? 'Migration Planifiée' : 'Planned Migration';
    return isFr ? 'Sous Surveillance' : 'Under Watch';
  };

  const getDomainLabel = (domain: ProductReferentielRow['domain']): string => {
    if (domain === 'LAN Datacenter') return isFr ? 'LAN Datacenter' : 'Datacenter LAN';
    return domain;
  };

  const selectedVendor = useMemo(
    () => VENDOR_EXPERTISE_ITEMS.find((v) => v.id === selectedVendorId) || VENDOR_EXPERTISE_ITEMS[0],
    [selectedVendorId]
  );

  const filteredReferentiel = useMemo(
    () =>
      domainFilter === 'ALL'
        ? referentielRows
        : referentielRows.filter((row) => row.domain === domainFilter),
    [domainFilter, referentielRows]
  );

  const fleetSummary = useMemo(() => {
    const totalUnits = referentielRows.reduce((acc, r) => acc + r.activeUnits, 0);
    const avgCompliance = Math.round(
      referentielRows.reduce((acc, r) => acc + r.compliancePct, 0) / Math.max(1, referentielRows.length)
    );
    const validatedCount = referentielRows.filter((r) => r.statusKey === 'validated').length;
    return { totalUnits, avgCompliance, validatedCount, totalProducts: referentielRows.length };
  }, [referentielRows]);

  const reportingChartData = useMemo(
    () =>
      MONTHLY_REPORTING_DATA.map((item) => ({
        month: isFr ? item.monthFr : item.monthEn,
        conformiteRef: item.conformiteRef,
        docsAJour: item.docsAJour,
      })),
    [isFr]
  );

  const generatedDocMarkdown = useMemo(() => {
    const today = new Date().toISOString().slice(0, 10);
    if (isFr) {
      if (docTemplate === 'DAT') {
        return `# DAT — Dossier d'Architecture Technique (Sécurité Réseau & Datacenter)
- **Projet :** ${docProjectName}
- **Entité / Client :** ${docClientEntity}
- **Date / Version :** ${today} · v2.1 (Statut : Validé Autorité Technique)

## 1. Architecture Périmétrique Multi-Constructeurs (Niveau Expert)
- **Pare-feux Edge & Core :** Clusters HA Palo Alto (PAN-OS 11.1 via Panorama), Fortinet (FortiGate multi-VDOM FGCP) et Check Point (Quantum R81.20 ClusterXL / VSX).
- **Rupture Protocolaire & Répartition de Charge :** F5 BIG-IP (LTM + AWAF + DNS/GTM) en coupure DMZ avec offload TLS 1.3 strict et politiques OWASP.

## 2. Architecture LAN Datacenter (Cisco / Arista / VXLAN-EVPN)
- **Commutation & Routage Underlay :** Paires Cisco Nexus (vPC) et Arista EOS (MLAG) interconnectées en Spine-Leaf via OSPF/eBGP + BFD (150 ms).
- **Évolution Overlay :** Préparation VXLAN / MP-BGP EVPN (L2/L3 VNI, Anycast Gateway) pour l'isolation multi-tenant.

## 3. Matrice de Flux, Haute Disponibilité & Conformité
- Zéro flux direct WAN -> Production (passage obligatoire Firewall + F5 AWAF).
- Journalisation Syslog TLS 1.3 vers SIEM/Loki, sauvegardes automatisées et conformité référentiel produits (${fleetSummary.avgCompliance}%).`;
      }

      if (docTemplate === 'LLD_FW_F5') {
        return `# LLD — Low-Level Design : Firewalls (Palo Alto / Fortinet / Check Point) & F5 BIG-IP
- **Projet :** ${docProjectName}
- **Entité :** ${docClientEntity}
- **Date :** ${today}

## 1. Paramétrage Firewalls (Palo Alto / Fortinet / Check Point)
- **HA & Synchronisation :** Active/Passive avec liens Heartbeat dédiés (HA1/HA2, FGCP, Sync ClusterXL) et préemption désactivée.
- **Routage Dynamique :** Peering BGP/OSPF authentifié (TCP-AO / MD5) vers Leaf Cisco/Arista avec filtres Prefix-List stricts.
- **Politiques de Sécurité :** Principe de moindre privilège (App-ID / User-ID, IPS strict, log-at-session-end).

## 2. Paramétrage F5 BIG-IP (LTM / AWAF / GTM)
- **Virtual Servers :** Profil ClientSSL TLS 1.3 uniquement, HSTS/CSP injectés par iRule, SNAT Pool dédié.
- **AWAF :** Mode Blocking après 14 jours de Learning, protection OWASP Top 10 & Rate-Limiting L7.
- **Health Monitors :** Sondes applicatives HTTPS (/healthz) toutes les 5s, bascule automatique en 16s.`;
      }

      if (docTemplate === 'DEX_HA') {
        return `# DEX — Dossier d'Exploitation & Procédures de Bascule HA / PRA
- **Projet :** ${docProjectName}
- **Entité :** ${docClientEntity}
- **Date :** ${today}

## 1. Exploitation Courante & Supervision
- Vérification quotidienne état HA : Panorama / FortiManager / SmartConsole / F5 DSC Sync Status.
- Contrôle de dérive par rapport au Référentiel Produits (${fleetSummary.validatedCount}/${fleetSummary.totalProducts} familles au standard).

## 2. Plan de Bascule Haute Disponibilité (Test Trimestriel)
1. Pré-check sessions actives, routes BGP/OSPF et synchronisations d'état (pfsync/HA2/FGCP/ClusterXL).
2. Bascule contrôlée du nœud Primaire vers Secondaire (RTO cible < 5 s, perte < 2 paquets).
3. Validation applicative sur Virtual Servers F5 LTM/GTM et journaux SIEM.
4. Consignation du résultat dans le Reporting mensuel.`;
      }

      return `# LLD — Architecture LAN Datacenter (Cisco Nexus, Arista EOS, OSPF/BGP & VXLAN/EVPN)
- **Projet :** ${docProjectName}
- **Entité :** ${docClientEntity}
- **Date :** ${today}

## 1. Topologie Physique & Commutation (Pratique)
- **Cisco Nexus :** Domaines vPC avec Peer-Keepalive hors-bande, LACP actif, BPDU Guard & Root Guard.
- **Arista EOS :** Spine-Leaf avec paires Leaf MLAG (VLAN 4094), gestion CloudVision CVP.

## 2. Routage OSPF & BGP (Pratique)
- Underlay L3 point-à-point (/31) avec OSPF aire 0 ou eBGP privé (AS 65100–65299), ECMP 4 chemins et BFD.
- Annonce contrôlée des préfixes VIP F5 (RHI — Route Health Injection) et zones pare-feux.

## 3. Cible VXLAN / EVPN (Notions & Cadrage)
- Encapsulation VXLAN (UDP 4789) sur Loopback VTEP avec plan de contrôle MP-BGP EVPN (Type-2 MAC/IP, Type-5 Subnet).
- Attribution des L2 VNI par VLAN métier et L3 VNI par VRF pour cloisonnement tenant.`;
    }

    // English Markdown deliverables
    if (docTemplate === 'DAT') {
      return `# DAT — Technical Architecture Document (Network Security & Datacenter)
- **Project:** ${docProjectName}
- **Entity / Client:** ${docClientEntity}
- **Date / Version:** ${today} · v2.1 (Status: Approved by Design Authority)

## 1. Multi-Vendor Perimeter Architecture (Expert Level)
- **Edge & Core Firewalls:** HA clusters across Palo Alto (PAN-OS 11.1 via Panorama), Fortinet (FortiGate multi-VDOM FGCP), and Check Point (Quantum R81.20 ClusterXL / VSX).
- **Protocol Break & Load Balancing:** F5 BIG-IP (LTM + AWAF + DNS/GTM) in DMZ with strict TLS 1.3 offload and OWASP security policies.

## 2. Datacenter LAN Architecture (Cisco / Arista / VXLAN-EVPN)
- **Switching & Underlay Routing:** Cisco Nexus (vPC) and Arista EOS (MLAG) leaf pairs interconnected in Spine-Leaf via OSPF/eBGP + BFD (150 ms).
- **Overlay Roadmap:** VXLAN / MP-BGP EVPN readiness (L2/L3 VNI, Distributed Anycast Gateway) for multi-tenant isolation.

## 3. Flow Matrix, High Availability & Compliance
- Zero direct WAN -> Production flows (mandatory Firewall + F5 AWAF inspection path).
- Encrypted Syslog TLS 1.3 streaming to SIEM/Loki, automated config backups, and product baseline compliance (${fleetSummary.avgCompliance}%).`;
    }

    if (docTemplate === 'LLD_FW_F5') {
      return `# LLD — Low-Level Design: Firewalls (Palo Alto / Fortinet / Check Point) & F5 BIG-IP
- **Project:** ${docProjectName}
- **Entity:** ${docClientEntity}
- **Date:** ${today}

## 1. Firewall Configuration Baseline (Palo Alto / Fortinet / Check Point)
- **HA & State Sync:** Active/Passive with dedicated Heartbeat links (HA1/HA2, FGCP, ClusterXL Sync) and preemption disabled.
- **Dynamic Routing:** Authenticated BGP/OSPF peering (TCP-AO / MD5) to Cisco/Arista Leaf switches with strict Prefix-List filters.
- **Security Policies:** Least-privilege enforcement (App-ID / User-ID, strict IPS profiles, log-at-session-end).

## 2. F5 BIG-IP Configuration Baseline (LTM / AWAF / GTM)
- **Virtual Servers:** TLS 1.3-only ClientSSL profile, HSTS/CSP headers injected via iRule, dedicated SNAT Pool.
- **AWAF:** Blocking mode enabled after 14-day policy learning, OWASP Top 10 & L7 DDoS rate limiting.
- **Health Monitors:** HTTPS (/healthz) probes every 5s with automatic 16s pool member failover.`;
    }

    if (docTemplate === 'DEX_HA') {
      return `# DEX — Operations Runbook & HA / DR Failover Procedures
- **Project:** ${docProjectName}
- **Entity:** ${docClientEntity}
- **Date:** ${today}

## 1. Daily Operations & Health Verification
- Daily HA sync validation across Panorama, FortiManager, SmartConsole, and F5 DSC clusters.
- Configuration drift audit against the Product Catalog (${fleetSummary.validatedCount}/${fleetSummary.totalProducts} families at golden standard).

## 2. Quarterly High-Availability Failover Drill
1. Pre-check active sessions, BGP/OSPF routing tables, and state sync (pfsync/HA2/FGCP/ClusterXL).
2. Execute controlled failover from Primary to Secondary node (target RTO < 5s, < 2 dropped packets).
3. Validate end-to-end service reachability across F5 LTM/GTM Virtual Servers and SIEM logs.
4. Record RTO metrics and sign-off in monthly executive reporting.`;
    }

    return `# LLD — Datacenter LAN Architecture (Cisco Nexus, Arista EOS, OSPF/BGP & VXLAN/EVPN)
- **Project:** ${docProjectName}
- **Entity:** ${docClientEntity}
- **Date:** ${today}

## 1. Physical Topology & Switching (Hands-On)
- **Cisco Nexus:** vPC domains with out-of-band Peer-Keepalive, active LACP, BPDU Guard, and Root Guard.
- **Arista EOS:** Spine-Leaf fabric with MLAG Leaf pairs (VLAN 4094) managed via CloudVision CVP.

## 2. OSPF & BGP Routing (Hands-On)
- Point-to-point L3 underlay (/31 links) running OSPF Area 0 or private eBGP (AS 65100–65299), 4-way ECMP, and BFD.
- Controlled advertisement of F5 VIP prefixes (RHI — Route Health Injection) and firewall security zones.

## 3. VXLAN / EVPN Target Architecture (Working Knowledge)
- VXLAN encapsulation (UDP 4789) on Loopback VTEPs with MP-BGP EVPN control plane (Type-2 MAC/IP, Type-5 Subnet).
- L2 VNI mapping per workload VLAN and L3 VNI per VRF for multi-tenant isolation.`;
  }, [docTemplate, docProjectName, docClientEntity, fleetSummary, isFr]);

  const cycleProductStatus = (id: string) => {
    const order: LifecycleKey[] = ['validated', 'migration', 'watch'];
    setReferentielRows((prev) =>
      prev.map((row) => {
        if (row.id !== id) return row;
        const nextIdx = (order.indexOf(row.statusKey) + 1) % order.length;
        return { ...row, statusKey: order[nextIdx] };
      })
    );
  };

  const handleCopySnippet = async () => {
    try {
      await navigator.clipboard.writeText(selectedVendor.productionSnippet);
      setCopiedSnippet(true);
      setTimeout(() => setCopiedSnippet(false), 1800);
    } catch {
      setCopiedSnippet(false);
    }
  };

  const handleCopyDoc = async () => {
    try {
      await navigator.clipboard.writeText(generatedDocMarkdown);
      setCopiedDoc(true);
      setTimeout(() => setCopiedDoc(false), 1800);
    } catch {
      setCopiedDoc(false);
    }
  };

  const handleDownloadDoc = () => {
    const blob = new Blob([generatedDocMarkdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${docTemplate}-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportReferentielCsv = () => {
    const headers = isFr
      ? [
          'Domaine',
          'Constructeur',
          'Gamme / Modèles',
          'Version Référentiel (Golden)',
          'Version N-1 Supportée',
          'Date EoL',
          'Conformité (%)',
          'Équipements Actifs',
          'Statut',
          'Standard Durcissement',
        ]
      : [
          'Domain',
          'Vendor',
          'Hardware / Series',
          'Golden Standard Version',
          'Previous Supported (N-1)',
          'End-of-Life Date',
          'Compliance (%)',
          'Active Units',
          'Lifecycle Status',
          'Hardening Reference',
        ];
    const rows = referentielRows.map((r) => [
      getDomainLabel(r.domain),
      r.vendor,
      r.modelSeries,
      r.goldenVersion,
      r.previousSupported,
      r.eolDate,
      String(r.compliancePct),
      String(r.activeUnits),
      getStatusLabel(r.statusKey),
      r.hardeningRef,
    ]);
    const csv = [headers, ...rows]
      .map((line) => line.map((cell) => `"${cell.replace(/"/g, '""')}"`).join(','))
      .join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = isFr
      ? `Referentiel-Produits-Reseau-Securite-${new Date().toISOString().slice(0, 10)}.csv`
      : `Network-Security-Product-Catalog-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    setExportFeedback(isFr ? 'Référentiel CSV exporté' : 'Catalog CSV exported');
    setTimeout(() => setExportFeedback(null), 2400);
  };

  const handleExportReportingJson = () => {
    const payload = {
      reportType: isFr
        ? 'REPORTING_GOUVERNANCE_RESEAU_SECURITE_DATACENTER'
        : 'NETWORK_SECURITY_DATACENTER_GOVERNANCE_REPORT',
      generatedAtUtc: new Date().toISOString(),
      summary: {
        totalActiveAppliances: fleetSummary.totalUnits,
        globalReferentielCompliancePct: fleetSummary.avgCompliance,
        validatedProductLines: `${fleetSummary.validatedCount}/${fleetSummary.totalProducts}`,
        documentationUpToDatePct: 98,
        haFailoverTestsPassedPct: 100,
      },
      expertiseMatrix: VENDOR_EXPERTISE_ITEMS.map((v) => ({
        vendor: v.vendor,
        category: isFr ? v.categoryFr : v.categoryEn,
        level: getLevelLabel(v.levelKey),
        coveragePct: v.levelScore,
      })),
      productCatalog: referentielRows.map((r) => ({
        ...r,
        status: getStatusLabel(r.statusKey),
      })),
      monthlyTrend: reportingChartData,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = isFr
      ? `Reporting-Infrastructure-Securite-${new Date().toISOString().slice(0, 10)}.json`
      : `Security-Infrastructure-Reporting-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportFeedback(isFr ? 'Reporting JSON exporté' : 'Reporting JSON exported');
    setTimeout(() => setExportFeedback(null), 2400);
  };

  return (
    <section
      aria-label={
        isFr
          ? 'Référentiel Expert Firewall Palo Alto Fortinet Check Point, F5 Load Balancing, LAN Datacenter Cisco Arista VXLAN EVPN, Documentation et Reporting'
          : 'Expert Firewall Palo Alto Fortinet Check Point, F5 Load Balancing, Cisco Arista VXLAN EVPN Datacenter LAN, Technical Documentation and Reporting'
      }
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 sm:p-6 space-y-6"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4 pb-5 border-b border-slate-800">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-rose-400 font-semibold">
              {isFr
                ? 'Firewall Expert (Palo Alto · Fortinet · Check Point)'
                : 'Expert Firewalls (Palo Alto · Fortinet · Check Point)'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-400 font-semibold">F5 BIG-IP Expert</span>
            <span aria-hidden="true">·</span>
            <span>
              {isFr
                ? 'LAN DC Cisco / Arista / OSPF-BGP / VXLAN-EVPN'
                : 'Datacenter LAN Cisco / Arista / OSPF-BGP / VXLAN-EVPN'}
            </span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100 flex items-center gap-2">
            <Server className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>
              {isFr
                ? 'Architecture Sécurité Périmétrique, Load Balancing F5, LAN Datacenter & Gouvernance Produits'
                : 'Perimeter Firewall Architecture, F5 Load Balancing, Datacenter LAN & Product Catalog Governance'}
            </span>
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            {isFr
              ? 'Workbench opérationnel combinant l’expertise multi-constructeurs (Palo Alto, Fortinet, Check Point, F5), la pratique LAN datacenter (Cisco, Arista, OSPF/BGP et notions VXLAN/EVPN), la rédaction de documentation technique (DAT/LLD/DEX), la gestion des référentiels produits et le reporting exécutif.'
              : 'Operational engineering workbench unifying expert Palo Alto, Fortinet, Check Point, and F5 BIG-IP governance, hands-on Cisco and Arista datacenter LAN (OSPF/BGP & VXLAN/EVPN fundamentals), DAT/LLD/DEX technical documentation, product baseline catalogs, and executive KPI reporting.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportReferentielCsv}
            className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            <span>{isFr ? 'Export Référentiel (.csv)' : 'Export Catalog (.csv)'}</span>
          </button>
          <button
            type="button"
            onClick={handleExportReportingJson}
            className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{exportFeedback || (isFr ? 'Exporter Reporting (.json)' : 'Export Reporting (.json)')}</span>
          </button>
        </div>
      </div>

      {/* Interactive Mode Selector Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs">
        {(
          [
            {
              id: 'expertise',
              label: isFr ? '01. Firewalls, F5 & LAN Datacenter' : '01. Firewalls, F5 & Datacenter LAN',
            },
            {
              id: 'referentiel_produits',
              label: isFr
                ? `02. Référentiels Produits (${referentielRows.length})`
                : `02. Product Catalog (${referentielRows.length})`,
            },
            {
              id: 'documentation',
              label: isFr
                ? '03. Documentation Technique (DAT/LLD/DEX)'
                : '03. Technical Documentation (DAT/LLD/DEX)',
            },
            {
              id: 'reporting',
              label: isFr ? '04. Reporting & KPI' : '04. Executive Reporting & KPIs',
            },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-3.5 py-2 rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === tab.id
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-cyan-700/60'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: Expertise Matrix + Config Templates */}
      {activeTab === 'expertise' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left 5 cols: Stack selector + proficiency bar chart */}
          <div className="xl:col-span-5 space-y-4">
            <div className="space-y-1.5">
              {VENDOR_EXPERTISE_ITEMS.map((item) => {
                const isSelected = item.id === selectedVendor.id;
                const levelColor =
                  item.levelKey === 'expert'
                    ? 'text-emerald-400'
                    : item.levelKey === 'practitioner'
                      ? 'text-cyan-400'
                      : 'text-purple-400';
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedVendorId(item.id)}
                    className={`w-full text-left p-3 rounded-xl border transition-colors flex items-center justify-between gap-2 cursor-pointer ${
                      isSelected
                        ? 'bg-slate-950 border-cyan-500/75 text-slate-100'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-bold truncate">{item.vendor}</div>
                      <div className="text-[11px] text-slate-400 truncate">
                        {isFr ? item.categoryFr : item.categoryEn}
                      </div>
                    </div>
                    <span className={`text-[11px] font-mono font-semibold shrink-0 ${levelColor}`}>
                      {getLevelLabel(item.levelKey)}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="rounded-xl bg-slate-950 border border-slate-800 p-3.5">
              <div className="text-[11px] font-mono text-slate-400 mb-2">
                {isFr
                  ? 'Cartographie Niveau de Maîtrise Technique (%)'
                  : 'Technical Proficiency Coverage (%)'}
              </div>
              <div className="h-[195px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={VENDOR_EXPERTISE_ITEMS.map((v) => ({
                      name: v.vendor.split(' ')[0],
                      score: v.levelScore,
                      color: v.accentColor,
                      level: getLevelLabel(v.levelKey),
                    }))}
                    layout="vertical"
                    margin={{ top: 2, right: 16, left: 4, bottom: 2 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                    <XAxis
                      type="number"
                      domain={[0, 100]}
                      tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                      axisLine={{ stroke: '#334155' }}
                      tickLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={74}
                      tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'monospace' }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(34, 211, 238, 0.08)' }}
                      contentStyle={{
                        backgroundColor: '#020617',
                        border: '1px solid #334155',
                        borderRadius: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                        color: '#f1f5f9',
                      }}
                      formatter={(val, _n, props: any) => [
                        `${val ?? 0}% (${props?.payload?.level ?? ''})`,
                        isFr ? 'Maîtrise' : 'Proficiency',
                      ]}
                    />
                    <Bar dataKey="score" radius={[0, 4, 4, 0]} barSize={15}>
                      {VENDOR_EXPERTISE_ITEMS.map((entry) => (
                        <Cell key={entry.id} fill={entry.accentColor} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Right 7 cols: Deep technical details + CLI config baseline */}
          <div className="xl:col-span-7 rounded-xl bg-slate-950 border border-slate-800 p-5 flex flex-col justify-between space-y-5">
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <div className="text-[11px] font-mono text-cyan-400">
                    {isFr ? selectedVendor.categoryFr : selectedVendor.categoryEn}
                  </div>
                  <h3 className="text-base font-bold text-slate-100 mt-0.5">{selectedVendor.vendor}</h3>
                </div>
                <span className="text-xs font-mono font-semibold text-emerald-400">
                  {getLevelLabel(selectedVendor.levelKey)} · {selectedVendor.levelScore}%
                </span>
              </div>

              <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                {isFr ? selectedVendor.scopeSummaryFr : selectedVendor.scopeSummaryEn}
              </p>

              <div className="space-y-2">
                <div className="text-[11px] font-mono text-amber-300 font-semibold">
                  {isFr
                    ? 'Compétences Opérationnelles & Ingénierie Couvertes'
                    : 'Operational Engineering Capabilities Covered'}
                </div>
                <ul className="space-y-2 text-xs text-slate-300">
                  {(isFr ? selectedVendor.keyCapabilitiesFr : selectedVendor.keyCapabilitiesEn).map((cap) => (
                    <li key={cap} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      <span>{cap}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="rounded-lg bg-slate-900 border border-slate-800 overflow-hidden">
              <div className="px-3.5 py-2 border-b border-slate-800 flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-300 flex items-center gap-1.5">
                  <Sliders className="w-3.5 h-3.5 text-cyan-400" />
                  <span>
                    {isFr ? selectedVendor.productionSnippetTitleFr : selectedVendor.productionSnippetTitleEn}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopySnippet()}
                  className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedSnippet ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>
                    {copiedSnippet
                      ? isFr
                        ? 'Copié'
                        : 'Copied'
                      : isFr
                        ? 'Copier CLI'
                        : 'Copy CLI'}
                  </span>
                </button>
              </div>
              <pre className="p-3.5 text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
                {selectedVendor.productionSnippet}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Product Catalog Governance */}
      {activeTab === 'referentiel_produits' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
              {(['ALL', 'Firewall', 'Load Balancing', 'LAN Datacenter'] as const).map((dom) => (
                <button
                  key={dom}
                  type="button"
                  onClick={() => setDomainFilter(dom)}
                  className={`px-3 py-1 rounded-md transition-colors cursor-pointer ${
                    domainFilter === dom
                      ? 'bg-cyan-500/20 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {dom === 'ALL'
                    ? isFr
                      ? `Tous (${referentielRows.length})`
                      : `All (${referentielRows.length})`
                    : getDomainLabel(dom)}
                </button>
              ))}
            </div>
            <span className="text-xs font-mono text-slate-400">
              {isFr
                ? 'Cliquez sur un statut pour mettre à jour le cycle de vie du référentiel'
                : 'Click any status badge to cycle its product catalog lifecycle state'}
            </span>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400 bg-slate-900/70">
                  <th className="py-3 px-4">{isFr ? 'Domaine & Constructeur' : 'Domain & Vendor'}</th>
                  <th className="py-3 px-3">{isFr ? 'Gamme Matérielle' : 'Hardware / Series'}</th>
                  <th className="py-3 px-3">{isFr ? 'Version Référentiel (Golden)' : 'Golden Baseline Version'}</th>
                  <th className="py-3 px-3">{isFr ? 'Parc & Conformité' : 'Fleet & Compliance'}</th>
                  <th className="py-3 px-3">{isFr ? 'Fin de Support (EoL)' : 'End of Life (EoL)'}</th>
                  <th className="py-3 px-3">{isFr ? 'Standard Durcissement' : 'Hardening Baseline'}</th>
                  <th className="py-3 px-4 text-right">{isFr ? 'Statut Cycle de Vie' : 'Lifecycle Status'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono">
                {filteredReferentiel.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-3 px-4">
                      <div className="font-sans font-bold text-slate-100">{row.vendor}</div>
                      <div className="text-[10px] text-cyan-400">{getDomainLabel(row.domain)}</div>
                    </td>
                    <td className="py-3 px-3 font-sans text-slate-300">{row.modelSeries}</td>
                    <td className="py-3 px-3">
                      <div className="text-emerald-300 font-semibold">{row.goldenVersion}</div>
                      <div className="text-[10px] text-slate-500">N-1: {row.previousSupported}</div>
                    </td>
                    <td className="py-3 px-3 tabular-nums">
                      <div className="text-slate-100 font-bold">
                        {row.compliancePct}% {isFr ? 'conforme' : 'compliant'}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        {row.activeUnits} {isFr ? 'équipements' : 'appliances'}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-slate-300 tabular-nums">{row.eolDate}</td>
                    <td className="py-3 px-3 text-[11px] text-slate-400">{row.hardeningRef}</td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => cycleProductStatus(row.id)}
                        className={`px-2.5 py-1 rounded-md border text-[11px] font-semibold cursor-pointer transition-colors ${
                          row.statusKey === 'validated'
                            ? 'bg-emerald-950/60 border-emerald-700/80 text-emerald-300'
                            : row.statusKey === 'migration'
                              ? 'bg-amber-950/60 border-amber-700/80 text-amber-300'
                              : 'bg-rose-950/60 border-rose-700/80 text-rose-300'
                        }`}
                      >
                        {getStatusLabel(row.statusKey)}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: Technical Documentation Generator (DAT / LLD / DEX) */}
      {activeTab === 'documentation' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-4 rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-4">
            <div className="space-y-1">
              <div className="text-xs font-mono text-cyan-400 font-semibold flex items-center gap-1.5">
                <BookOpen className="w-3.5 h-3.5" />
                <span>
                  {isFr ? 'Générateur de Documentation Technique' : 'Technical Documentation Generator'}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                {isFr
                  ? 'Produisez instantanément un DAT, LLD Firewall/F5, DEX Bascule HA ou LLD LAN Datacenter au format Markdown prêt pour comité d’architecture.'
                  : 'Instantly generate board-ready DAT, Firewall/F5 LLD, HA Failover DEX, or Datacenter LAN LLD deliverables in Markdown format.'}
              </p>
            </div>

            <div className="space-y-2">
              <label className="block text-[11px] font-mono text-slate-400">
                {isFr ? 'Type de Livrable' : 'Deliverable Template'}
              </label>
              <div className="grid grid-cols-2 gap-1.5 font-mono text-xs">
                {(
                  [
                    { id: 'DAT', label: isFr ? 'DAT Architecture' : 'DAT Architecture' },
                    { id: 'LLD_FW_F5', label: 'LLD FW & F5' },
                    { id: 'DEX_HA', label: isFr ? 'DEX & Bascule HA' : 'DEX & HA Failover' },
                    { id: 'LLD_DC_LAN', label: isFr ? 'LLD LAN DC' : 'LLD Datacenter LAN' },
                  ] as const
                ).map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    onClick={() => setDocTemplate(tpl.id)}
                    className={`px-2.5 py-2 rounded-lg border text-left transition-colors cursor-pointer ${
                      docTemplate === tpl.id
                        ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200 font-semibold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tpl.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2.5">
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  {isFr ? 'Nom du Projet' : 'Project Name'}
                </label>
                <input
                  type="text"
                  value={docProjectName}
                  onChange={(e) => setDocProjectName(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  {isFr ? 'Entité / Client' : 'Entity / Client'}
                </label>
                <input
                  type="text"
                  value={docClientEntity}
                  onChange={(e) => setDocClientEntity(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-2">
              <button
                type="button"
                onClick={() => void handleCopyDoc()}
                className="flex-1 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                {copiedDoc ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>
                  {copiedDoc
                    ? isFr
                      ? 'Copié'
                      : 'Copied'
                    : isFr
                      ? 'Copier (.md)'
                      : 'Copy (.md)'}
                </span>
              </button>
              <button
                type="button"
                onClick={handleDownloadDoc}
                className="flex-1 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>{isFr ? 'Télécharger .md' : 'Download .md'}</span>
              </button>
            </div>
          </div>

          <div className="xl:col-span-8 rounded-xl bg-slate-950 border border-slate-800 overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400">
              <span>
                {isFr
                  ? `Aperçu Livrable Technique (${docTemplate}.md)`
                  : `Technical Deliverable Preview (${docTemplate}.md)`}
              </span>
              <span className="text-emerald-400">
                {isFr
                  ? 'Prêt Revue Pair & Comité Architecture'
                  : 'Ready for Peer Review & Architecture Board'}
              </span>
            </div>
            <pre className="p-4 text-xs font-mono text-slate-200 whitespace-pre-wrap overflow-x-auto leading-relaxed flex-1">
              {generatedDocMarkdown}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 4: Executive Reporting & KPI / KRI */}
      {activeTab === 'reporting' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400">
                {isFr ? 'Conformité Référentiel Produits' : 'Product Catalog Compliance'}
              </div>
              <div className="text-2xl font-bold text-emerald-400 tabular-nums">{fleetSummary.avgCompliance}%</div>
              <div className="text-[10px] text-slate-500">
                {fleetSummary.totalUnits} {isFr ? 'équipements suivis' : 'tracked appliances'}
              </div>
            </div>
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400">
                {isFr ? 'Documentation DAT / LLD / DEX' : 'DAT / LLD / DEX Coverage'}
              </div>
              <div className="text-2xl font-bold text-cyan-300 tabular-nums">98%</div>
              <div className="text-[10px] text-slate-500">
                {isFr ? 'À jour & signée Autorité Technique' : 'Up-to-date & Design Authority signed'}
              </div>
            </div>
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400">
                {isFr ? 'Tests de Bascule HA (FW / F5 / DC)' : 'HA Failover Drills (FW / F5 / DC)'}
              </div>
              <div className="text-2xl font-bold text-emerald-400 tabular-nums">100%</div>
              <div className="text-[10px] text-slate-500">
                {isFr ? 'RTO moyen 2.4 s · 0 incident' : 'Avg RTO 2.4s · 0 incidents'}
              </div>
            </div>
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[11px] text-slate-400">
                {isFr ? 'Obsolescences Critiques < 6 Mois' : 'Critical EoL Risks < 6 Months'}
              </div>
              <div className="text-2xl font-bold text-amber-300 tabular-nums">1</div>
              <div className="text-[10px] text-slate-500">
                {isFr ? 'Migration Check Point R81.20 en cours' : 'Check Point R81.20 migration underway'}
              </div>
            </div>
          </div>

          <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                <BarChart3 className="w-4 h-4 text-cyan-400" />
                <span>
                  {isFr
                    ? 'Reporting Mensuel — Conformité Référentiel Produits & Couverture Documentation (%)'
                    : 'Monthly Reporting — Product Catalog Compliance & Documentation Coverage (%)'}
                </span>
              </div>
              <span className="text-[11px] font-mono text-slate-400">
                {isFr
                  ? 'Comité Sécurité & Direction Infrastructure · 6 derniers mois'
                  : 'Security Board & Infrastructure Directorate · Last 6 months'}
              </span>
            </div>

            <div className="h-[240px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={reportingChartData} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                  <XAxis
                    dataKey="month"
                    tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'monospace' }}
                    axisLine={{ stroke: '#334155' }}
                    tickLine={false}
                  />
                  <YAxis
                    domain={[60, 100]}
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#f1f5f9',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'monospace' }} />
                  <Bar
                    dataKey="conformiteRef"
                    name={isFr ? 'Conformité Référentiel (%)' : 'Product Catalog Compliance (%)'}
                    fill="#22d3ee"
                    radius={[4, 4, 0, 0]}
                    barSize={22}
                  />
                  <Bar
                    dataKey="docsAJour"
                    name={isFr ? 'Documentation DAT/LLD à jour (%)' : 'DAT/LLD Documentation Up-to-Date (%)'}
                    fill="#34d399"
                    radius={[4, 4, 0, 0]}
                    barSize={22}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
