import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Shield,
  Sparkles,
  Terminal,
  FileText,
  HeartPulse,
  Binary,
  FlaskConical,
  History,
  Home,
  Network,
  Radar,
  Globe,
  Menu,
  X,
  Activity,
  Cpu,
  Zap,
  ArrowRightLeft,
  Grid,
  Lock,
  Radio,
  Satellite,
  ArrowLeft,
  Leaf,
  BookOpen,
  CreditCard,
  Languages,
  LogIn,
  LogOut,
  Cloud,
  Layers,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  AlertTriangle,
  Server,
  CornerDownLeft,
  Eye,
  FileCheck2,
  Scale,
  Award,
  ShieldAlert,
  KeyRound,
  Link2,
  Archive,
  Sun,
  Moon,
  Crosshair,
  ClipboardCheck,
  Database,
  ShieldCheck,
  RefreshCw,
  HardDrive,
  GitFork,
  Presentation,
  Fingerprint,
  Landmark,
} from 'lucide-react';
import { useI18n, SUPPORTED_LANGUAGES, LanguageCode } from '../i18n/translations';
import { useFirebase } from '../context/FirebaseContext';
import { useAccessControl } from '../context/AccessControlContext';
import { RBAC_ROLES } from '../lib/accessControl';
import { useTheme } from '../context/ThemeContext';
import { ZuluSyncClock } from './ZuluSyncClock';
import { AegisCoreLogo } from './AegisCoreLogo';
import {
  FirewallNode,
  EdrSensor,
  TelemetryEvent,
  IncidentAnalysisResult,
  SoarPlaybook,
  FirewallAssetLifecycle,
} from '../types/security';

export type AppNavTab =
  | 'overview'
  | 'banking_ops'
  | 'military_defense'
  | 'cti_maps'
  | 'infra_status'
  | 'threat_intel'
  | 'siem_hub'
  | 'telecom_carrier'
  | 'dark_web_intel'
  | 'zero_day_intel'
  | 'topology'
  | 'routing_protocols'
  | 'architecture'
  | 'full_circle_epc'
  | 'telemetry_matrix'
  | 'file_gateway'
  | 'pqc_readiness'
  | 'vpn_pqc'
  | 'pqc_tunnel_monitor'
  | 'ztna'
  | 'zero_trust_agents'
  | 'pam_microseg_hub'
  | 'rbac_abac'
  | 'discovery'
  | 'grc_eu_nasscom'
  | 'dora_compliance'
  | 'nis2_recyf'
  | 'security_policy_ops'
  | 'cyber_insurance'
  | 'anssi_backup'
  | 'legal_vault'
  | 'uspto_ip_office'
  | 'chain_of_custody'
  | 'six_sigma_qc'
  | 'crisis_sectors'
  | 'health'
  | 'green_dc'
  | 'firewalls'
  | 'multi_os_lab'
  | 'sandbox'
  | 'lifecycle'
  | 'hardware_audit'
  | 'edr'
  | 'predictive'
  | 'training'
  | 'soar'
  | 'red_team'
  | 'knowledge'
  | 'oss_sbom'
  | 'billing';

interface TopNavProps {
  activeTab: AppNavTab;
  setActiveTab: (tab: AppNavTab) => void;
  onOpenRuleSynthesizer: () => void;
  onOpenExportReport: () => void;
  onOpenComplianceArtifacts?: () => void;
  onTriggerThreatSweep: () => void;
  onReturnToLanding?: () => void;
  onOpenPresentation?: () => void;
  isAnalyzing: boolean;
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  lifecycleAssets?: FirewallAssetLifecycle[];
  telemetryEvents?: TelemetryEvent[];
  latestAnalysis?: IncidentAnalysisResult | null;
  playbooks?: SoarPlaybook[];
  onSelectFirewall?: (fwId: string) => void;
  onSelectSensor?: (sensorId: string) => void;
  onSelectPlaybook?: (playbookId: string) => void;
  infoconLevel?: 1 | 2 | 3 | 4 | 5;
  children?: React.ReactNode;
}

type NavAccent = 'cyan' | 'emerald' | 'amber' | 'purple';

interface NavItemConfig {
  id: AppNavTab;
  icon: React.ComponentType<{ className?: string }>;
  iconColor: string;
  accent?: NavAccent;
  keywords: string;
}

interface NavGroupConfig {
  groupKey:
    | 'operations'
    | 'architectureZtna'
    | 'defenseFleet'
    | 'aiAutomation'
    | 'governanceInvestors';
  items: NavItemConfig[];
}

const NAV_GROUPS: NavGroupConfig[] = [
  {
    groupKey: 'operations',
    items: [
      { id: 'overview', icon: Home, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'home dashboard soc overview kpi summary graphics studio 6-engine 3d webgl threejs blackops stealth radar ring exploded canvas particle packet flow chord d3 spectral waterfall spectrogram oscilloscope sunburst svg png vimana pqc hsm ml-dsa slh-dsa project finance ot it quantum gateway qgw qg-ot-rupture-qgw catkdf qkd qber protocol rupture modbus scada isa62443 clearance messenger ml-kem freeipa keycloak pam legal evidence export signed pdf audit trail forensic' },
      { id: 'banking_ops', icon: Landmark, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'central bank banking financial tier-1 ecb target2 t2s swift csp iso 20022 rbi rtgs neft fedwire cls cbdc bis cpmi iosco tiber-eu dora nis2 nasscom policy diff rollback four-eyes global deny list bulk cidr stix 2.1 fs-isac cert-eu cert-in incident war room shift handoff compliance evidence scheduler alert routing escalation matrix quiet hours' },
      { id: 'military_defense', icon: ShieldAlert, iconColor: 'text-amber-400', accent: 'amber', keywords: 'military defense infocon roe black ops blackops deception radar mitre engage canary tarpit sinkhole worm pcap openstack neutron ovn keystone barbican hsm ironic tpm ptp stratum-1 gnss holdover csac cds optical diode tlp nato secret tempest sdip-27 emcon stix 2.1 taxii 2.1 ovhcloud otc' },
      { id: 'cti_maps', icon: Globe, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'cti map globe 3d geo radar threat intelligence caribbean gcf scf nap of the americas miami arcos amx sam monet pccs maya brusa' },
      { id: 'infra_status', icon: Satellite, iconColor: 'text-sky-400', accent: 'cyan', keywords: 'satellite leo meo geo subsea fiber cable infrastructure status global caribbean fiber southern caribbean fiber nap of the americas miami guadeloupe arcos-1 amx-1 sam-1 monet pccs maya-1 brusa aero maritime security overlay satcom ais adsb spoofing firmware ml-dsa ecdis flight control' },
      { id: 'threat_intel', icon: Radio, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'ioc cisa kev feodo threat feed black ops blackops emcon silent drop tarpit sinkhole mitre engage canary decoy worm pcap radar asn d3 geodesic arc openbsd pf freebsd ipfw linux nftables persistent table drop rule cve cvss 7.0 download export csv json vulnerability risk management zero day darkweb osint leak brand audit open source commercial' },
      { id: 'siem_hub', icon: Database, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'siem splunk hec spl ibm qradar leef aql tls 1.3 mtls mutual certificate auth rsyslog n8n workflow webhook soar microsoft sentinel kql asim google secops chronicle udm yara-l sekoia exabeam logrhythm cef wazuh elastic elk ecs opensearch sigma graylog gelf clickhouse vector otlp syslog commercial open source log forwarding' },
      { id: 'telecom_carrier', icon: Radio, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'telecom carrier mno 5g sa sba slicing sepp ss7 diameter gtp-u gtp-c signaling firewall salt typhoon lawful intercept calea etsi paw camara gsma open gateway sim swap ddos flowspec bgp rpki open ran oran wg11 nesas scas tm forum oda subsea das orange deutsche telekom vodafone telefonica bt att verizon tmobile ntt singtel airtel jio etisalat stc' },
      { id: 'dark_web_intel', icon: Eye, iconColor: 'text-rose-400', accent: 'purple', keywords: 'dark web threat intelligence google search grounding leaked credentials infostealer stealer logs enterprise infrastructure paste dumps ransomware breach monitoring' },
      { id: 'zero_day_intel', icon: AlertTriangle, iconColor: 'text-rose-400', accent: 'amber', keywords: 'proactive zero-day intelligence cisa kev nvd cve database openbsd freebsd linux alerts panel version cross-reference vulnerability exposure' },
    ],
  },
  {
    groupKey: 'architectureZtna',
    items: [
      { id: 'architecture', icon: Layers, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'system architecture diagram svg ebpf xdp offload ha clustering ztna gateway sovereign eu datacenter zip upload pqc ml-kem deploy secnumcloud hld lld 7-tier hld-t7 ot it quantum gateway qgw protocol rupture qkd catkdf' },
      { id: 'full_circle_epc', icon: RefreshCw, iconColor: 'text-teal-400', accent: 'emerald', keywords: 'full circle epc engineering procurement construction commissioning fat sat pac fac fidic silver book yellow book turnkey datacenter subsea 5g nuclear smr port circular decommissioning weee nist 800-88 sbom hld lld closed loop lifecycle' },
      { id: 'topology', icon: Network, iconColor: 'text-purple-400', accent: 'purple', keywords: 'topology threat density heatmap microsegmentation purdue ot ics dmz graph europe caribbean nap americas zoom worldwide attack origins ioc arcs vxlan geneve vni evpn tlv multi-tenancy overlay spine leaf vtep' },
      { id: 'routing_protocols', icon: GitFork, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'lsr label switching router lsp path loss jitter lfib vpnv4 frr twamp cidr vlsm subnetting supernet mtu mss clamping encapsulation overhead qos diffserv dscp hfsc cake ecn dnssec dot doh doq anycast unbound rpz zerotrustbsd vimanasystems customer edge ce pf.conf anchors openbgpd wireguard ikev2 iked l2tpv3 ipfix suricata zeek nis2 gdpr ecmp wcmp ucmp dlb dynamic load balancing flowlet resilient hashing hrw polarization is-is iso 10589 net nsap dis lsp tlv ti-lfa segment routing sr-mpls srv6 ospf ospfv2 ospfv3 lsa lsdb area dr bdr abr asbr bgp mp-bgp evpn flowspec rpki rov bgpsec tcp-ao gtsm eigrp dual rip ripng babel rift openfabric olsrv2 bgp-ls pcep ieee 802.1aq spb trill 802.1q mstp rstp 802.1ax lacp 802.1ae macsec mpls ldp rsvp-te bfd vrrp hsrp carp pim multicast router protocols glossary doi isbn' },
      { id: 'ztna', icon: Lock, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'zero trust ztna pqc enclave posture identity ml-kem iam pam jit vault four eyes break glass wireguard gnu pgp gnupg openpgp oauth oidc x25519 presharedkey nist nis2 dora pci-dss lpm anssi iso27001 iec62443 soc2' },
      { id: 'zero_trust_agents', icon: Fingerprint, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'zero trust agents pep continuous attestation spiffe svid tpm 2.0 ebpf nftables openbsd pf freebsd capsicum ipfw windows wfp macos endpointsecurity kubernetes ambient mesh ot ics industrial sdp ai mcp proxy ml-kem-768 nist sp 800-207 quarantine yaml provisioner' },
      { id: 'pam_microseg_hub', icon: KeyRound, iconColor: 'text-amber-400', accent: 'amber', keywords: 'cyberark privilege cloud conjur wallix bastion anssi cspn bsi bsz illumio core pce ven vmware nsx nsx-t nsx 4.x dfw distributed firewall vrf vpc avi networks nsx advanced load balancer waf pam microsegmentation zero trust soar api synthesizer' },
      { id: 'rbac_abac', icon: ShieldCheck, iconColor: 'text-purple-400', accent: 'purple', keywords: 'rbac abac role based attribute access control policy decision point pdp xacml opa rego nist 800-162 permissions clearance tenant zone governance' },
      { id: 'file_gateway', icon: ArrowRightLeft, iconColor: 'text-purple-400', accent: 'purple', keywords: 'ot it quantum gateway diode air-gap file gateway quarantine pqc ml-kem-768 ml-kem-1024 qkd protocol rupture tunnel lifespan emergency rekey transatlantic gcf scf nap' },
      { id: 'pqc_readiness', icon: KeyRound, iconColor: 'text-purple-400', accent: 'purple', keywords: 'pqc readiness scorecard nist sp 800-227 fips 203 ml-kem ml-dsa quantum resistance encrypted tunnels migration hndl rsa ecdh anssi hybrid' },
      { id: 'vpn_pqc', icon: Lock, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'open source vpn pqc tunneling strongswan rfc 9370 ikev2 wireguard rosenpass classic mceliece openvpn dco openssl 3.5 liboqs oqsprovider openbsd iked sntrup761 libreswan nss ml-kem-1024 ml-dsa-65 swanctl wg0' },
      { id: 'pqc_tunnel_monitor', icon: Activity, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'pqc tunnel monitor ml-kem-768 ml-kem-1024 hybrid encapsulation keys quantum-safe handshake latency wireguard openvpn peers rosenpass tls 1.3 real-time telemetry' },
    ],
  },
  {
    groupKey: 'defenseFleet',
    items: [
      { id: 'firewalls', icon: Shield, iconColor: 'text-sky-400', accent: 'cyan', keywords: 'firewall openbsd pf freebsd ipfw linux nftables palo alto fortinet cisco rules asn geofencing eastern europe southeast asia bgp rtbh blocklist n8n' },
      { id: 'multi_os_lab', icon: Terminal, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'openbsd freebsd linux kernel lab capability matrix config synthesizer monoculture 3-tier pf openbgpd iked pledge unveil karl retguard sev-es tcplro capsicum vnet jails openzfs bectl ktls netmap dtrace pkgbase ebpf xdp sched_ext landlock ipe nftables ip-tfs io_uring krsi tetragon wireguard' },
      { id: 'edr', icon: Cpu, iconColor: 'text-amber-400', accent: 'amber', keywords: 'edr xdr endpoint sensor process tree forensics memory fim yara' },
      { id: 'telemetry_matrix', icon: Grid, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'surface health matrix heatmap severity telemetry' },
      { id: 'discovery', icon: Radar, iconColor: 'text-sky-400', accent: 'cyan', keywords: 'network discovery arp snmp iot fingerprint scanner' },
      { id: 'lifecycle', icon: History, iconColor: 'text-slate-400', accent: 'cyan', keywords: 'asset lifecycle firmware eol eos patch compliance cve supply chain security sbom cyclonedx spdx sha256 manufacturer hash verification tamper hardware' },
      { id: 'hardware_audit', icon: Server, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'physical hardware audit rack appliances sbom cyclonedx spdx firmware integrity sha256 cve cisa kev tpm pcr0 pcr7 attestation sweep redfish ipmi bmc' },
    ],
  },
  {
    groupKey: 'aiAutomation',
    items: [
      { id: 'predictive', icon: Activity, iconColor: 'text-rose-400', accent: 'cyan', keywords: 'predictive ai behavioral kill chain anomaly mitre incident' },
      { id: 'soar', icon: Zap, iconColor: 'text-amber-400', accent: 'amber', keywords: 'soar playbook remediation automation response agent incident briefing shift handover gemini support tickets wireshark pcap tshark ebpf traceability red team purple team blue team console adversary emulation tlpt legal evidence export signed pdf audit trail forensic rationale' },
      { id: 'red_team', icon: Crosshair, iconColor: 'text-red-400', accent: 'amber', keywords: 'red team purple team blue team black ops blackops deception radar emcon sinkhole quad-team graphics studio adversary emulation mitre attack engage tlpt dora simulation graphql postgresql kill chain' },
      { id: 'sandbox', icon: FlaskConical, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'virtual sandbox simulation rule pre-flight' },
      { id: 'training', icon: Binary, iconColor: 'text-sky-400', accent: 'cyan', keywords: 'model training isolation forest gmm dbscan unsupervised ml' },
    ],
  },
  {
    groupKey: 'governanceInvestors',
    items: [
      { id: 'grc_eu_nasscom', icon: Scale, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'grc governance risk compliance eu nasscom dsci dsf dpf responsible ai genai gdpr eu ai act nis2 dora cra data act csrd esrs dpdp act 2023 cert-in 6h 6-hour rbi it governance sebi cscrf gcc india scc tia cross-border corridor roi waiver charter' },
      { id: 'dora_compliance', icon: FileCheck2, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'dora compliance ciso regulatory reporting eu 2022/2554 system uptime incident response times mttd mttc pqc key rotation audit logs ml-kem-768 pdf export dora risk matrix business functions outage impact rto recovery time objectives security budget allocation rosi' },
      { id: 'nis2_recyf', icon: ClipboardCheck, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'nis2 recyf anssi conformite reglementaire sensibilisation formation phishing utilisateurs tableaux de bord indicateurs kpi alertes incidents anomalies audit si interne projets security by design linux windows proxmox docker terraform veeam backup cisco fortinet fortigate' },
      { id: 'security_policy_ops', icon: ShieldCheck, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'pssi politique securite controle niveau 1 derogations exceptions mco maintien conditions operationnelles supervision incidents problemes audits internes externes recommandations remise conformite guides standards referent solutions innovantes veille technologique preconisation architectures techniques pilotage equipes outils environnement pqc qkd' },
      { id: 'cyber_insurance', icon: ShieldCheck, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'cyber insurance assurance underwriting chubb beazley axa xl coalition active insurance travelers munich re lloyds lma5567 lma5569 war exclusion attestation gap ccm continuous control monitoring nist csf 2.0 iso 27001 soc 2 type ii cyber essentials plus broker binder premium estimator fido2 mfa worm backup pam' },
      { id: 'anssi_backup', icon: HardDrive, iconColor: 'text-cyan-400', accent: 'emerald', keywords: 'anssi certified backup restore sauvegarde restauration atempo tina miria lina secnumcloud 3.2 cspn eviden trustway proteccio primx outscale cloud temple ovhcloud worm compliance mode 3-2-1-1-0 air gap lto-9 clean room active directory forest recovery pra pca' },
      { id: 'legal_vault', icon: Scale, iconColor: 'text-amber-400', accent: 'amber', keywords: 'legal evidence vault witness statement forensic screenshot upload ed25519 sha256 sha3 eidas cpc 202 iso 27037 judicial admissibility pdf export attestation' },
      { id: 'uspto_ip_office', icon: Award, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'uspto us patent office intellectual property ip patent docket provisional non-provisional utility 35 usc 101 alice 112 111 287a virtual patent marking ids form pto sb 08a rule 56 ads pto aia 14 track one fee calculator micro small large entity trademark tsdr teas nice class 009 042 dtsa trade secret prior art cpc art unit' },
      { id: 'chain_of_custody', icon: Link2, iconColor: 'text-cyan-400', accent: 'cyan', keywords: 'forensic chain of custody sha-256 hash chain incident lifecycle initial detection resolution court evidence digital signature ed25519 pdf tamper audit' },
      { id: 'six_sigma_qc', icon: Award, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'six sigma quality control black belt cp cpk pp ppk spc control chart i-mr histogram dpmo yield dmaic incident response time firewall throughput' },
      { id: 'crisis_sectors', icon: ShieldAlert, iconColor: 'text-rose-400', accent: 'purple', keywords: 'postgresql acid pitr rollback checkpoint sql github schema scaleway tls hardening dora nis2 nist pci-dss anssi bsi c5 finma mas trm fedramp country jurisdiction blood bank train rail ertms aeronautics maritime subsea water power grid nuclear smr space gnss critical infrastructure crisis' },
      { id: 'health', icon: HeartPulse, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'health dora evidence locker nis2 anssi pci-dss uptime compliance audit' },
      { id: 'green_dc', icon: Leaf, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'green datacenter energy pue carbon cooling sustainability esg pdf' },
      { id: 'knowledge', icon: BookOpen, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'knowledge research whitepaper glossary academic isbn doi nist ot it quantum gateway qgw hld-t7 isa62443 protocol rupture catkdf qkd vxlan geneve vni evpn tlv multi-tenancy overlay topology primer' },
      { id: 'oss_sbom', icon: Scale, iconColor: 'text-emerald-400', accent: 'emerald', keywords: 'bsd bsd-2 bsd-3 isc mit apache apache-2.0 permissive open source sbom spdx cyclonedx license freebsd openbsd pf opnsense zeek dpdk valkey liboqs crowdsec authentik openstack keycloak opencti opentelemetry envoy smallstep trivy' },
      { id: 'billing', icon: CreditCard, iconColor: 'text-amber-400', accent: 'amber', keywords: 'investors pitch traction roadmap market pricing licensing billing cfo roi budget justification europe crisis ciso board aeronautical maritime military terms conditions purchase limitation of liability contract legal erp open source dolibarr odoo tryton erpnext ofbiz fec factur-x chorus pro mandat administratif cour des comptes acpr dgfip sepa b2b sasu sas statuts siren siret expert comptable oec commissaire aux comptes cac cncc these memoire project finance trade finance letter of credit sblc cession dailly factoring bpifrance eib red purple blue team legal evidence sha256 multilingual eu invoice sbom dspm llm firewall easm deception worm tpm security clearance verification igi 1300 drsd dgsi nato eu secret fsc hpm google sheets microsoft word docx lawyer judge legal audit stakeholder esg impact pdf sfdr csrd eu taxonomy dscr covenant stability' },
    ],
  },
];

type SearchCategory = 'all' | 'devices' | 'incidents' | 'sections';

interface SearchResultItem {
  id: string;
  category: Exclude<SearchCategory, 'all'>;
  kindLabel: string;
  title: string;
  subtitle: string;
  destinationLabel: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'normal';
  icon: React.ComponentType<{ className?: string }>;
  iconColor: string;
  searchableText: string;
  onSelect: () => void;
}

function getActiveItemClasses(accent: NavAccent = 'cyan'): string {
  switch (accent) {
    case 'emerald':
      return 'bg-emerald-500/12 text-emerald-200 border-emerald-500/35 font-semibold';
    case 'amber':
      return 'bg-amber-500/12 text-amber-200 border-amber-500/35 font-semibold';
    case 'purple':
      return 'bg-purple-500/12 text-purple-200 border-purple-500/35 font-semibold';
    default:
      return 'bg-cyan-500/12 text-cyan-200 border-cyan-500/35 font-semibold';
  }
}

export const TopNav: React.FC<TopNavProps> = ({
  activeTab,
  setActiveTab,
  onOpenRuleSynthesizer,
  onOpenExportReport,
  onOpenComplianceArtifacts,
  onTriggerThreatSweep,
  onReturnToLanding,
  onOpenPresentation,
  isAnalyzing,
  firewalls = [],
  edrSensors = [],
  lifecycleAssets = [],
  telemetryEvents = [],
  latestAnalysis = null,
  playbooks = [],
  onSelectFirewall,
  onSelectSensor,
  onSelectPlaybook,
  infoconLevel = 3,
  children,
}) => {
  const { lang, setLang, t } = useI18n();
  const { user, signInWithGoogle, signOutUser, isSigningIn, socConfig, saveSocConfig } = useFirebase();
  const { activeSubject } = useAccessControl();
  const { theme, setTheme } = useTheme();
  const [isMobileDrawerOpen, setIsMobileDrawerOpen] = useState(false);
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(false);

  // Global search state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchCategory, setSearchCategory] = useState<SearchCategory>('all');
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [isMobileSearchOpen, setIsMobileSearchOpen] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(0);

  const searchContainerRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const mobileSearchInputRef = useRef<HTMLInputElement>(null);

  // Close mobile drawer on Escape
  useEffect(() => {
    if (!isMobileDrawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsMobileDrawerOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isMobileDrawerOpen]);

  // Global Cmd+K / Ctrl+K shortcut to focus global search
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (window.innerWidth < 768) {
          setIsMobileSearchOpen(true);
          setIsSearchOpen(true);
          setTimeout(() => mobileSearchInputRef.current?.focus(), 20);
        } else {
          setIsSearchOpen(true);
          searchInputRef.current?.focus();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Dismiss search dropdown on outside click
  useEffect(() => {
    if (!isSearchOpen && !isMobileSearchOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (
        searchContainerRef.current &&
        !searchContainerRef.current.contains(event.target as Node)
      ) {
        setIsSearchOpen(false);
        setIsMobileSearchOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    return () => document.removeEventListener('mousedown', handlePointerDown);
  }, [isSearchOpen, isMobileSearchOpen]);

  const handleLanguageChange = (nextLang: LanguageCode) => {
    setLang(nextLang);
    if (user) {
      void saveSocConfig({
        preferredLanguage: nextLang,
        carbonAwareEnabled: socConfig?.carbonAwareEnabled ?? true,
        defaultCarbonTargetPct: socConfig?.defaultCarbonTargetPct ?? 35,
        autonomousSoarMode: socConfig?.autonomousSoarMode ?? true,
      });
    }
  };

  const handleSelectTab = (tab: AppNavTab) => {
    setActiveTab(tab);
    setIsMobileDrawerOpen(false);
  };

  const closeSearch = () => {
    setIsSearchOpen(false);
    setIsMobileSearchOpen(false);
    setSearchQuery('');
    setSearchCategory('all');
    setHighlightedIndex(0);
  };

  // Build unified live search index across Devices, Incidents, and Configuration Sections
  const allSearchItems = useMemo<SearchResultItem[]>(() => {
    const items: SearchResultItem[] = [];

    // 1. Infrastructure Devices: Firewalls
    firewalls.forEach((fw) => {
      items.push({
        id: `fw-${fw.id}`,
        category: 'devices',
        kindLabel: t.consoleNav.search.deviceKindFirewall,
        title: fw.name,
        subtitle: `${fw.ip} · ${fw.osVersion} · ${fw.location}`,
        destinationLabel: t.consoleNav.tabs.firewalls,
        severity: fw.status === 'degraded' ? 'high' : 'normal',
        icon: Shield,
        iconColor: fw.status === 'degraded' ? 'text-amber-400' : 'text-sky-400',
        searchableText: `${fw.name} ${fw.ip} ${fw.osVersion} ${fw.location} ${fw.type} ${fw.status} firewall`,
        onSelect: () => {
          if (onSelectFirewall) {
            onSelectFirewall(fw.id);
          } else {
            setActiveTab('firewalls');
          }
          closeSearch();
        },
      });
    });

    // 1b. Infrastructure Devices: EDR Sensors
    edrSensors.forEach((sensor) => {
      items.push({
        id: `edr-${sensor.id}`,
        category: 'devices',
        kindLabel: t.consoleNav.search.deviceKindSensor,
        title: sensor.hostname,
        subtitle: `${sensor.ip} · ${sensor.os} · ${sensor.status.toUpperCase()}`,
        destinationLabel: t.consoleNav.tabs.edr,
        severity:
          sensor.status === 'quarantined'
            ? 'critical'
            : sensor.status === 'warning'
            ? 'high'
            : 'normal',
        icon: Cpu,
        iconColor:
          sensor.status === 'quarantined'
            ? 'text-rose-400'
            : sensor.status === 'warning'
            ? 'text-amber-400'
            : 'text-emerald-400',
        searchableText: `${sensor.hostname} ${sensor.ip} ${sensor.os} ${sensor.kernelEngine} ${sensor.status} edr xdr sensor host`,
        onSelect: () => {
          if (onSelectSensor) {
            onSelectSensor(sensor.id);
          } else {
            setActiveTab('edr');
          }
          closeSearch();
        },
      });
    });

    // 1c. Infrastructure Devices: Lifecycle Assets (non-duplicate hardware entries)
    lifecycleAssets.forEach((asset) => {
      items.push({
        id: `asset-${asset.id}`,
        category: 'devices',
        kindLabel: t.consoleNav.search.deviceKindAsset,
        title: asset.nodeName,
        subtitle: `${asset.hardwareModel} · ${asset.currentFirmware} · ${asset.patchCompliance}`,
        destinationLabel: t.consoleNav.tabs.lifecycle,
        severity:
          asset.patchCompliance === 'CRITICAL_CVE'
            ? 'critical'
            : asset.patchCompliance === 'EOL_WARNING' || asset.patchCompliance === 'PATCH_REQUIRED'
            ? 'medium'
            : 'normal',
        icon: Server,
        iconColor:
          asset.patchCompliance === 'CRITICAL_CVE' ? 'text-rose-400' : 'text-slate-400',
        searchableText: `${asset.nodeName} ${asset.hardwareModel} ${asset.platform} ${asset.currentFirmware} ${asset.patchCompliance} eol lifecycle`,
        onSelect: () => {
          setActiveTab('lifecycle');
          closeSearch();
        },
      });
    });

    // 2. Incidents: Active Behavioral Analysis Incident
    if (latestAnalysis) {
      const mitreText = latestAnalysis.mitreAttacks
        .map((m) => `${m.techniqueId} ${m.techniqueName} ${m.tactic}`)
        .join(' ');
      items.push({
        id: `incident-${latestAnalysis.incidentId}`,
        category: 'incidents',
        kindLabel: t.consoleNav.search.incidentKindActive,
        title: `${latestAnalysis.incidentId} — ${latestAnalysis.threatClassification}`,
        subtitle: `${latestAnalysis.severity} · ${latestAnalysis.confidenceScore.toFixed(1)}% · ${latestAnalysis.predictiveBehaviorModel.currentKillChainPhase}`,
        destinationLabel: t.consoleNav.tabs.predictive,
        severity:
          latestAnalysis.severity === 'CRITICAL'
            ? 'critical'
            : latestAnalysis.severity === 'HIGH'
            ? 'high'
            : 'medium',
        icon: AlertTriangle,
        iconColor:
          latestAnalysis.severity === 'CRITICAL' ? 'text-rose-400' : 'text-amber-400',
        searchableText: `${latestAnalysis.incidentId} ${latestAnalysis.threatClassification} ${latestAnalysis.severity} ${mitreText} incident`,
        onSelect: () => {
          setActiveTab('predictive');
          closeSearch();
        },
      });
    }

    // 2b. Incidents: SOAR Remediation Playbooks
    playbooks.forEach((pb) => {
      items.push({
        id: `playbook-${pb.playbookId}`,
        category: 'incidents',
        kindLabel: t.consoleNav.search.incidentKindPlaybook,
        title: `${pb.playbookId} — ${pb.title}`,
        subtitle: `${pb.mitreCoverage.slice(0, 3).join(', ')} · ~${pb.estimatedContainmentSeconds}s`,
        destinationLabel: t.consoleNav.tabs.soar,
        severity: pb.executionStatus === 'running' ? 'high' : 'normal',
        icon: Zap,
        iconColor: 'text-amber-400',
        searchableText: `${pb.playbookId} ${pb.title} ${pb.objective} ${pb.scenarioType} ${pb.mitreCoverage.join(' ')} soar playbook incident`,
        onSelect: () => {
          if (onSelectPlaybook) {
            onSelectPlaybook(pb.playbookId);
          } else {
            setActiveTab('soar');
          }
          closeSearch();
        },
      });
    });

    // 2c. Incidents: Notable Recent Telemetry Events (prioritize high/critical/alert events)
    const notableEvents = telemetryEvents
      .filter(
        (ev) =>
          ev.severity === 'critical' ||
          ev.severity === 'high' ||
          ev.action === 'BLOCK' ||
          ev.action === 'QUARANTINE' ||
          ev.action === 'ALERT'
      )
      .slice(0, 10);

    notableEvents.forEach((ev) => {
      const matchedFw = firewalls.find(
        (f) => f.name.toLowerCase() === ev.device.toLowerCase()
      );
      const matchedSensor = edrSensors.find(
        (s) => s.hostname.toLowerCase() === ev.device.toLowerCase()
      );
      items.push({
        id: `event-${ev.id}`,
        category: 'incidents',
        kindLabel: t.consoleNav.search.incidentKindAlert,
        title: `${ev.device}: ${ev.message}`,
        subtitle: `${ev.severity.toUpperCase()} · ${ev.action} · ${ev.srcIp} -> ${ev.dstIp}:${ev.dstPort}${ev.mitreTechnique ? ` · ${ev.mitreTechnique}` : ''}`,
        destinationLabel: matchedFw
          ? t.consoleNav.tabs.firewalls
          : matchedSensor
          ? t.consoleNav.tabs.edr
          : t.consoleNav.tabs.telemetry_matrix,
        severity:
          ev.severity === 'critical'
            ? 'critical'
            : ev.severity === 'high'
            ? 'high'
            : 'medium',
        icon: Radio,
        iconColor:
          ev.severity === 'critical'
            ? 'text-rose-400'
            : ev.severity === 'high'
            ? 'text-amber-400'
            : 'text-cyan-400',
        searchableText: `${ev.id} ${ev.device} ${ev.platform} ${ev.srcIp} ${ev.dstIp} ${ev.message} ${ev.action} ${ev.severity} ${ev.mitreTechnique || ''} ${ev.mitreTactic || ''}`,
        onSelect: () => {
          if (matchedFw && onSelectFirewall) {
            onSelectFirewall(matchedFw.id);
          } else if (matchedSensor && onSelectSensor) {
            onSelectSensor(matchedSensor.id);
          } else {
            setActiveTab('telemetry_matrix');
          }
          closeSearch();
        },
      });
    });

    // 3. Configuration & Dashboard Sections (all 21 modules)
    NAV_GROUPS.forEach((group) => {
      const groupTitle = t.consoleNav.groups[group.groupKey];
      group.items.forEach((item) => {
        const label = t.consoleNav.tabs[item.id];
        items.push({
          id: `section-${item.id}`,
          category: 'sections',
          kindLabel: groupTitle,
          title: label,
          subtitle: groupTitle,
          destinationLabel: label,
          icon: item.icon,
          iconColor: item.iconColor,
          searchableText: `${label} ${groupTitle} ${item.id} ${item.keywords}`,
          onSelect: () => {
            setActiveTab(item.id);
            closeSearch();
          },
        });
      });
    });

    // 3b. Configuration Utilities (Rule Synthesizer & Export Report)
    items.push({
      id: 'tool-rule-synthesizer',
      category: 'sections',
      kindLabel: t.consoleNav.search.sectionKindTool,
      title: t.consoleNav.actions.ruleSynthesizer,
      subtitle: 'OpenBSD PF · FreeBSD IPFW · Linux nftables · PAN-OS',
      destinationLabel: t.consoleNav.actions.ruleSynthesizer,
      icon: Terminal,
      iconColor: 'text-cyan-400',
      searchableText: `${t.consoleNav.actions.ruleSynthesizer} rule converter synthesizer firewall config cli`,
      onSelect: () => {
        closeSearch();
        onOpenRuleSynthesizer();
      },
    });

    items.push({
      id: 'tool-export-report',
      category: 'sections',
      kindLabel: t.consoleNav.search.sectionKindTool,
      title: t.nav.exportReport,
      subtitle: 'NIST · CISA · DORA PDF & JSON Compliance Snapshot',
      destinationLabel: t.nav.exportReport,
      icon: FileText,
      iconColor: 'text-cyan-400',
      searchableText: `${t.nav.exportReport} export compliance pdf json report audit`,
      onSelect: () => {
        closeSearch();
        onOpenExportReport();
      },
    });

    return items;
  }, [
    firewalls,
    edrSensors,
    lifecycleAssets,
    telemetryEvents,
    latestAnalysis,
    playbooks,
    t,
    onSelectFirewall,
    onSelectSensor,
    onSelectPlaybook,
    setActiveTab,
    onOpenRuleSynthesizer,
    onOpenExportReport,
  ]);

  // Filter results by query and active category tab
  const { filteredResults, categoryCounts } = useMemo(() => {
    const tokens = searchQuery
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);

    const matchedByQuery =
      tokens.length === 0
        ? [
            // Smart Quick-Jump defaults when input is focused but empty
            ...allSearchItems.filter((item) => item.category === 'incidents').slice(0, 2),
            ...allSearchItems.filter((item) => item.category === 'devices').slice(0, 3),
            ...allSearchItems
              .filter(
                (item) =>
                  item.id === 'section-architecture' ||
                  item.id === 'section-cti_maps' ||
                  item.id === 'section-health' ||
                  item.id === 'section-green_dc'
              )
              .slice(0, 4),
          ]
        : allSearchItems.filter((item) => {
            const haystack = item.searchableText.toLowerCase();
            return tokens.every((tok) => haystack.includes(tok));
          });

    const counts = {
      all: matchedByQuery.length,
      devices: matchedByQuery.filter((i) => i.category === 'devices').length,
      incidents: matchedByQuery.filter((i) => i.category === 'incidents').length,
      sections: matchedByQuery.filter((i) => i.category === 'sections').length,
    };

    const byCategory =
      searchCategory === 'all'
        ? matchedByQuery
        : matchedByQuery.filter((i) => i.category === searchCategory);

    return {
      filteredResults: byCategory.slice(0, 12),
      categoryCounts: counts,
    };
  }, [allSearchItems, searchQuery, searchCategory]);

  // Reset highlighted index when filtered list shrinks
  useEffect(() => {
    setHighlightedIndex(0);
  }, [searchQuery, searchCategory]);

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      setIsSearchOpen(false);
      setIsMobileSearchOpen(false);
      e.currentTarget.blur();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setIsSearchOpen(true);
      setHighlightedIndex((prev) =>
        filteredResults.length === 0 ? 0 : (prev + 1) % filteredResults.length
      );
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      setIsSearchOpen(true);
      setHighlightedIndex((prev) =>
        filteredResults.length === 0
          ? 0
          : (prev - 1 + filteredResults.length) % filteredResults.length
      );
      return;
    }
    if (e.key === 'Enter' && filteredResults[highlightedIndex]) {
      e.preventDefault();
      filteredResults[highlightedIndex].onSelect();
    }
  };

  const activeTabLabel = t.consoleNav.tabs[activeTab];

  const renderNavGroups = (collapsed: boolean) => (
    <div className="space-y-4">
      {NAV_GROUPS.map((group, groupIdx) => (
        <div key={group.groupKey}>
          {collapsed ? (
            groupIdx > 0 && <div className="my-2.5 mx-2 border-t border-slate-800" />
          ) : (
            <div className="px-2.5 pb-1 mb-1.5 text-[11px] font-semibold tracking-wide text-slate-300 border-b border-slate-800/80">
              {t.consoleNav.groups[group.groupKey]}
            </div>
          )}

          <div className="space-y-0.5">
            {group.items.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              const label = t.consoleNav.tabs[item.id];
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelectTab(item.id)}
                  title={collapsed ? label : undefined}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full flex items-center rounded-lg border transition-colors text-left cursor-pointer ${
                    collapsed ? 'justify-center px-2 py-2' : 'gap-2.5 px-2.5 py-2'
                  } ${
                    isActive
                      ? getActiveItemClasses(item.accent)
                      : 'border-transparent text-slate-200 hover:text-white hover:bg-slate-850'
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${isActive ? '' : item.iconColor}`} />
                  {!collapsed && <span className={`text-xs truncate ${isActive ? 'font-semibold' : 'font-medium'}`}>{label}</span>}
                </button>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );

  const renderSearchDropdown = () => {
    if (!isSearchOpen) return null;

    const filterTabs: { key: SearchCategory; label: string; count: number }[] = [
      { key: 'all', label: t.consoleNav.search.all, count: categoryCounts.all },
      { key: 'devices', label: t.consoleNav.search.devices, count: categoryCounts.devices },
      { key: 'incidents', label: t.consoleNav.search.incidents, count: categoryCounts.incidents },
      { key: 'sections', label: t.consoleNav.search.sections, count: categoryCounts.sections },
    ];

    return (
      <div
        role="listbox"
        aria-label={t.consoleNav.search.placeholder}
        className="absolute left-0 right-0 top-full mt-2 bg-slate-900 border border-slate-700/90 rounded-xl shadow-2xl overflow-hidden z-50"
      >
        {/* Filter Bar */}
        <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-1 overflow-x-auto no-scrollbar">
            {filterTabs.map((tab) => {
              const active = searchCategory === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => setSearchCategory(tab.key)}
                  className={`px-2 py-1 rounded-md text-[11px] font-medium whitespace-nowrap transition-colors flex items-center gap-1.5 ${
                    active
                      ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent hover:bg-slate-800/70'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>
          {!searchQuery.trim() && (
            <span className="hidden sm:inline text-[10px] font-mono uppercase tracking-wider text-slate-500 shrink-0">
              {t.consoleNav.search.quickJump}
            </span>
          )}
        </div>

        {/* Result Rows */}
        <div className="max-h-[360px] overflow-y-auto py-1.5">
          {filteredResults.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-slate-400">
              {t.consoleNav.search.noResults}
            </div>
          ) : (
            filteredResults.map((item, idx) => {
              const Icon = item.icon;
              const isHighlighted = idx === highlightedIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="option"
                  aria-selected={isHighlighted}
                  onMouseEnter={() => setHighlightedIndex(idx)}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={item.onSelect}
                  className={`w-full px-3 py-2 flex items-center justify-between gap-3 text-left transition-colors ${
                    isHighlighted ? 'bg-slate-800/90' : 'hover:bg-slate-800/60'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`w-4 h-4 shrink-0 ${item.iconColor}`} />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-xs font-medium text-slate-100 truncate">
                          {item.title}
                        </span>
                        <span className="text-[10px] font-mono text-slate-500 shrink-0">
                          {item.kindLabel}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 truncate">
                        {item.subtitle}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0 text-[10px] font-mono text-slate-400">
                    <span className="hidden sm:inline truncate max-w-[110px]">
                      {item.destinationLabel}
                    </span>
                    {isHighlighted && <CornerDownLeft className="w-3 h-3 text-cyan-400" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Footer Hint */}
        <div className="px-3 py-1.5 border-t border-slate-800 bg-slate-950/70 flex items-center justify-between text-[10px] font-mono text-slate-500">
          <span>{t.consoleNav.search.navigateHint}</span>
          <span className="tabular-nums">
            {filteredResults.length}/{categoryCounts.all}
          </span>
        </div>
      </div>
    );
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex font-sans selection:bg-cyan-500/20 selection:text-cyan-200">
      {/* Desktop Collapsible Left Sidebar */}
      <aside
        aria-label="SOC console navigation"
        className={`hidden lg:flex lg:flex-col sticky top-0 h-screen shrink-0 bg-slate-950 border-r border-slate-800/90 transition-[width] duration-200 select-none z-30 ${
          isSidebarCollapsed ? 'w-[68px]' : 'w-64'
        }`}
      >
        {/* Sidebar Brand Header (h-14 aligned with top bar) */}
        <div
          className={`h-14 shrink-0 border-b border-slate-800/90 flex items-center ${
            isSidebarCollapsed ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          <button
            type="button"
            onClick={() => handleSelectTab('overview')}
            className="flex items-center gap-2.5 min-w-0 group text-left"
            title="AegisCore XDR"
          >
            <AegisCoreLogo size="sm" className="shrink-0 group-hover:border-cyan-300 transition-colors" />
            {!isSidebarCollapsed && (
              <div className="min-w-0">
                <span className="block text-sm font-bold tracking-tight text-slate-100 group-hover:text-cyan-300 transition-colors truncate">
                  AegisCore XDR
                </span>
                <span className="block text-[10px] font-mono text-slate-500 truncate">
                  QuantumGate v3.0
                </span>
              </div>
            )}
          </button>

          {!isSidebarCollapsed && (
            <button
              type="button"
              onClick={() => setIsSidebarCollapsed(true)}
              className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-900 transition-colors shrink-0"
              title={t.consoleNav.actions.collapseSidebar}
              aria-label={t.consoleNav.actions.collapseSidebar}
            >
              <PanelLeftClose className="w-4 h-4" />
            </button>
          )}
        </div>

        {/* Scrollable Navigation Groups */}
        <nav className="flex-1 overflow-y-auto py-3 px-2.5 no-scrollbar">
          {renderNavGroups(isSidebarCollapsed)}
        </nav>

        {/* Pinned Sidebar Footer: Cloud Sync + Return to Website */}
        <div className="shrink-0 border-t border-slate-800/90 p-2.5 space-y-1.5 bg-slate-950">
          {user ? (
            <div
              className={`flex items-center rounded-lg bg-emerald-950/40 border border-emerald-800/70 text-xs font-mono ${
                isSidebarCollapsed ? 'justify-center p-2' : 'justify-between gap-2 px-2.5 py-2'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                <Cloud className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                {!isSidebarCollapsed && (
                  <span
                    className="text-emerald-200 truncate text-[11px]"
                    title={user.email || user.displayName || t.consoleNav.actions.synced}
                  >
                    {user.displayName?.split(' ')[0] || user.email?.split('@')[0] || t.consoleNav.actions.synced}
                  </span>
                )}
              </div>
              {!isSidebarCollapsed && (
                <button
                  type="button"
                  onClick={() => void signOutUser()}
                  className="text-slate-400 hover:text-rose-300 transition-colors shrink-0"
                  title={t.consoleNav.actions.signOut}
                  aria-label={t.consoleNav.actions.signOut}
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ) : (
            <button
              type="button"
              disabled={isSigningIn}
              onClick={() => void signInWithGoogle()}
              title={t.consoleNav.actions.cloudSync}
              className={`w-full flex items-center rounded-lg border border-cyan-800/60 bg-slate-900 hover:bg-slate-800 text-cyan-300 transition-colors disabled:opacity-50 ${
                isSidebarCollapsed ? 'justify-center p-2' : 'gap-2 px-2.5 py-2 text-xs font-mono font-medium'
              }`}
            >
              <LogIn className="w-3.5 h-3.5 shrink-0" />
              {!isSidebarCollapsed && (
                <span className="truncate">{t.consoleNav.actions.cloudSync}</span>
              )}
            </button>
          )}

          {onOpenPresentation && (
            <button
              type="button"
              onClick={onOpenPresentation}
              title="Executive Presentation Deck"
              className={`w-full flex items-center rounded-lg border border-cyan-500/35 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-200 hover:text-white transition-colors cursor-pointer ${
                isSidebarCollapsed ? 'justify-center p-2' : 'gap-2 px-2.5 py-2 text-xs font-medium'
              }`}
            >
              <Presentation className="w-3.5 h-3.5 shrink-0 text-cyan-400" />
              {!isSidebarCollapsed && <span className="truncate">Presentation Deck</span>}
            </button>
          )}

          {onReturnToLanding && (
            <button
              type="button"
              onClick={onReturnToLanding}
              title={t.nav.website}
              className={`w-full flex items-center rounded-lg border border-slate-800 bg-slate-900/60 hover:bg-slate-900 text-slate-300 hover:text-white transition-colors cursor-pointer ${
                isSidebarCollapsed ? 'justify-center p-2' : 'gap-2 px-2.5 py-2 text-xs font-medium'
              }`}
            >
              <ArrowLeft className="w-3.5 h-3.5 shrink-0" />
              {!isSidebarCollapsed && <span className="truncate">{t.nav.website}</span>}
            </button>
          )}
        </div>
      </aside>

      {/* Mobile / Tablet Slide-Over Drawer */}
      {isMobileDrawerOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
            onClick={() => setIsMobileDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside
            aria-label="Mobile SOC navigation"
            className="relative w-[290px] max-w-[85vw] h-full bg-slate-950 border-r border-slate-800 flex flex-col shadow-2xl z-10"
          >
            <div className="h-14 shrink-0 px-4 border-b border-slate-800 flex items-center justify-between">
              <button
                type="button"
                onClick={() => handleSelectTab('overview')}
                className="flex items-center gap-2.5 text-left"
              >
                <AegisCoreLogo size="sm" />
                <div>
                  <span className="block text-sm font-bold text-slate-100 leading-tight">
                    AegisCore XDR
                  </span>
                  <span className="block text-[10px] font-mono text-slate-500">
                    QuantumGate v3.0
                  </span>
                </div>
              </button>
              <button
                type="button"
                onClick={() => setIsMobileDrawerOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-900 border border-slate-800"
                aria-label={t.consoleNav.actions.closeMenu}
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <nav className="flex-1 overflow-y-auto py-3 px-3">
              {renderNavGroups(false)}
            </nav>

            <div className="shrink-0 border-t border-slate-800 p-3 space-y-2.5 bg-slate-950">
              {/* Theme Mode Switcher (Mobile) */}
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                  {theme === 'soc-light' ? (
                    <Sun className="w-3.5 h-3.5 text-amber-400" />
                  ) : (
                    <Moon className="w-3.5 h-3.5 text-cyan-400" />
                  )}
                  <span>Display Theme</span>
                </span>
                <div
                  role="group"
                  aria-label="Global theme controller"
                  className="inline-flex items-center p-0.5 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px]"
                >
                  <button
                    type="button"
                    onClick={() => setTheme('dark')}
                    aria-pressed={theme === 'dark'}
                    className={`px-2 py-0.5 rounded transition-colors whitespace-nowrap ${
                      theme === 'dark'
                        ? 'bg-cyan-500/15 text-cyan-200 font-bold border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    Dark
                  </button>
                  <button
                    type="button"
                    onClick={() => setTheme('soc-light')}
                    aria-pressed={theme === 'soc-light'}
                    className={`px-2 py-0.5 rounded transition-colors whitespace-nowrap ${
                      theme === 'soc-light'
                        ? 'bg-cyan-500/15 text-cyan-200 font-bold border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    SOC Light
                  </button>
                </div>
              </div>

              {/* Language Switcher */}
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                  <Languages className="w-3.5 h-3.5" />
                  {t.consoleNav.actions.language}
                </span>
                <div className="flex items-center gap-1">
                  {SUPPORTED_LANGUAGES.map((opt) => (
                    <button
                      key={opt.code}
                      type="button"
                      onClick={() => handleLanguageChange(opt.code)}
                      className={`px-1.5 py-0.5 rounded text-[11px] font-mono border transition-colors ${
                        lang === opt.code
                          ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-bold'
                          : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Quick Tools */}
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setIsMobileDrawerOpen(false);
                    onOpenRuleSynthesizer();
                  }}
                  className="px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs font-medium text-slate-200 flex items-center justify-center gap-1.5"
                >
                  <Terminal className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span className="truncate">{t.consoleNav.actions.ruleSynthesizer}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIsMobileDrawerOpen(false);
                    onOpenExportReport();
                  }}
                  className="px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs font-medium text-slate-200 flex items-center justify-center gap-1.5"
                >
                  <FileText className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="truncate">{t.nav.exportReport}</span>
                </button>
              </div>
              {onOpenComplianceArtifacts && (
                <button
                  type="button"
                  onClick={() => {
                    setIsMobileDrawerOpen(false);
                    onOpenComplianceArtifacts();
                  }}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-900 border border-cyan-800/80 text-xs font-medium text-cyan-300 flex items-center justify-center gap-1.5"
                >
                  <Archive className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="truncate">Compliance Artifacts</span>
                </button>
              )}

              {/* Cloud Sync + Website */}
              <div className="flex items-center gap-2">
                {user ? (
                  <button
                    type="button"
                    onClick={() => void signOutUser()}
                    className="flex-1 py-2 px-2.5 text-xs font-mono text-emerald-300 bg-emerald-950/40 rounded-lg border border-emerald-800/80 flex items-center justify-between gap-2 min-w-0"
                  >
                    <span className="truncate">{user.email || t.consoleNav.actions.synced}</span>
                    <LogOut className="w-3.5 h-3.5 text-rose-300 shrink-0" />
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={isSigningIn}
                    onClick={() => void signInWithGoogle()}
                    className="flex-1 py-2 px-2.5 text-xs font-mono font-medium text-cyan-300 bg-slate-900 rounded-lg border border-cyan-800/70 flex items-center justify-center gap-1.5 disabled:opacity-50"
                  >
                    <LogIn className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{t.consoleNav.actions.cloudSync}</span>
                  </button>
                )}

                {onReturnToLanding && (
                  <button
                    type="button"
                    onClick={() => {
                      setIsMobileDrawerOpen(false);
                      onReturnToLanding();
                    }}
                    className="py-2 px-3 text-xs font-medium text-slate-300 bg-slate-900 rounded-lg border border-slate-800 flex items-center gap-1.5 shrink-0"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>{t.nav.website}</span>
                  </button>
                )}
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Right Column: Clean Single-Row Top Bar + Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header
          ref={searchContainerRef}
          className="sticky top-0 z-20 h-14 shrink-0 bg-slate-950/90 backdrop-blur-md border-b border-slate-800/90 px-4 sm:px-6 flex items-center justify-between gap-3 select-none relative"
        >
          {/* Mobile Expanded Search Overlay */}
          {isMobileSearchOpen ? (
            <div className="md:hidden flex-1 flex items-center gap-2 relative">
              <div className="relative flex-1">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  ref={mobileSearchInputRef}
                  type="text"
                  value={searchQuery}
                  onFocus={() => setIsSearchOpen(true)}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setIsSearchOpen(true);
                  }}
                  onKeyDown={handleSearchKeyDown}
                  placeholder={t.consoleNav.search.shortPlaceholder}
                  aria-label={t.consoleNav.search.placeholder}
                  className="w-full pl-9 pr-8 py-1.5 text-xs bg-slate-900 border border-cyan-500/60 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                    aria-label="Clear search"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
              <button
                type="button"
                onClick={closeSearch}
                className="p-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white shrink-0"
                aria-label={t.consoleNav.actions.closeMenu}
              >
                <X className="w-4 h-4" />
              </button>
              {renderSearchDropdown()}
            </div>
          ) : (
            <>
              {/* Left Zone: Drawer/Sidebar Toggle + Active View Title */}
              <div className="flex items-center gap-2.5 min-w-0 shrink-0">
                <button
                  type="button"
                  onClick={() => setIsMobileDrawerOpen(true)}
                  className="lg:hidden p-2 -ml-1 rounded-lg text-slate-200 hover:text-white bg-slate-900 border border-slate-800 transition-colors shrink-0"
                  aria-label={t.consoleNav.actions.openMenu}
                  aria-expanded={isMobileDrawerOpen}
                >
                  <Menu className="w-4 h-4" />
                </button>

                {isSidebarCollapsed && (
                  <button
                    type="button"
                    onClick={() => setIsSidebarCollapsed(false)}
                    className="hidden lg:inline-flex p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-900 border border-slate-800 transition-colors shrink-0"
                    title={t.consoleNav.actions.expandSidebar}
                    aria-label={t.consoleNav.actions.expandSidebar}
                  >
                    <PanelLeftOpen className="w-4 h-4" />
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => handleSelectTab('overview')}
                  className="lg:hidden flex items-center gap-2 shrink-0"
                  title="AegisCore XDR"
                >
                  <AegisCoreLogo size="sm" />
                </button>

                <span className="text-sm font-semibold text-slate-100 truncate max-w-[140px] sm:max-w-[200px] xl:max-w-[240px]">
                  {activeTabLabel}
                </span>
              </div>

              {/* Center Zone: Global Operator Search Bar (Devices, Incidents & Sections) */}
              <div className="hidden md:block flex-1 max-w-md mx-2 relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={searchQuery}
                  onFocus={() => setIsSearchOpen(true)}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setIsSearchOpen(true);
                  }}
                  onKeyDown={handleSearchKeyDown}
                  placeholder={t.consoleNav.search.placeholder}
                  aria-label={t.consoleNav.search.placeholder}
                  aria-expanded={isSearchOpen}
                  aria-autocomplete="list"
                  className="w-full pl-9 pr-14 py-1.5 text-xs bg-slate-900/90 hover:bg-slate-900 focus:bg-slate-900 border border-slate-800 focus:border-cyan-500/60 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none transition-colors"
                />
                {searchQuery ? (
                  <button
                    type="button"
                    onClick={() => {
                      setSearchQuery('');
                      searchInputRef.current?.focus();
                    }}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                    aria-label="Clear search"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                ) : (
                  <kbd className="hidden lg:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono text-slate-500 bg-slate-950 border border-slate-800 rounded absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none">
                    ⌘K
                  </kbd>
                )}
                {renderSearchDropdown()}
              </div>

              {/* Right Zone: Compact Utility Actions + Primary CTA */}
              <div className="flex items-center gap-2 shrink-0">
                {/* Active RBAC / ABAC Persona Indicator */}
                <button
                  type="button"
                  onClick={() => handleSelectTab('rbac_abac')}
                  title={`Active RBAC/ABAC Persona: ${activeSubject.displayName} (${activeSubject.role} · ${activeSubject.clearanceLevel} · TPM ${activeSubject.deviceTrustScore}/100) — Click to open RBAC & ABAC Governance`}
                  className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border bg-purple-500/12 border-purple-500/40 text-purple-200 hover:bg-purple-500/20 text-[11px] font-mono font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-purple-300 shrink-0" />
                  <span>{RBAC_ROLES[activeSubject.role].shortLabel}</span>
                  <span className="text-[10px] text-purple-300/80">
                    {activeSubject.deviceTrustScore}
                  </span>
                </button>

                {/* Global INFOCON Posture Indicator */}
                <button
                  type="button"
                  onClick={() => handleSelectTab('military_defense')}
                  title={`Active Global Readiness: INFOCON ${infoconLevel} — Click to open Military Defense Command & OpenStack Control Plane`}
                  className={`hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-mono font-semibold tabular-nums transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    infoconLevel === 1
                      ? 'bg-rose-500/15 border-rose-500/50 text-rose-200 hover:bg-rose-500/25'
                      : infoconLevel === 2
                      ? 'bg-orange-500/15 border-orange-500/50 text-orange-200 hover:bg-orange-500/25'
                      : infoconLevel === 3
                      ? 'bg-amber-500/12 border-amber-500/45 text-amber-200 hover:bg-amber-500/20'
                      : infoconLevel === 4
                      ? 'bg-cyan-500/12 border-cyan-500/40 text-cyan-200 hover:bg-cyan-500/20'
                      : 'bg-emerald-500/12 border-emerald-500/40 text-emerald-200 hover:bg-emerald-500/20'
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                  <span>INFOCON {infoconLevel}</span>
                </button>

                {/* Persistent Military-Grade Zulu / UTC Global Sync Clock */}
                <ZuluSyncClock
                  onOpenTimingWatch={() => handleSelectTab('military_defense')}
                />

                {/* Mobile Search Trigger */}
                <button
                  type="button"
                  onClick={() => {
                    setIsMobileSearchOpen(true);
                    setIsSearchOpen(true);
                    setTimeout(() => mobileSearchInputRef.current?.focus(), 20);
                  }}
                  className="md:hidden p-2 rounded-lg text-slate-300 hover:text-white bg-slate-900 border border-slate-800 transition-colors"
                  aria-label={t.consoleNav.search.placeholder}
                >
                  <Search className="w-4 h-4" />
                </button>

                {/* Global Theme Controller (Dark vs. High-Contrast SOC Light) */}
                <div
                  role="group"
                  aria-label="Global theme mode"
                  title="Switch between Default Dark mode and High-Contrast SOC Light mode (optimized for forensic logs & network graphs)"
                  className="inline-flex items-center p-0.5 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px] shrink-0"
                >
                  <button
                    type="button"
                    onClick={() => setTheme('dark')}
                    aria-pressed={theme === 'dark'}
                    className={`inline-flex items-center gap-1 px-2 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      theme === 'dark'
                        ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    <Moon className="w-3 h-3 shrink-0" />
                    <span className="hidden xl:inline">Dark</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setTheme('soc-light')}
                    aria-pressed={theme === 'soc-light'}
                    className={`inline-flex items-center gap-1 px-2 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      theme === 'soc-light'
                        ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    <Sun className="w-3 h-3 shrink-0" />
                    <span className="hidden xl:inline">SOC Light</span>
                  </button>
                </div>

                {/* Language Switcher */}
                <div className="hidden sm:flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-lg px-2 py-1.5">
                  <Languages className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <select
                    aria-label={t.consoleNav.actions.language}
                    value={lang}
                    onChange={(e) => handleLanguageChange(e.target.value as LanguageCode)}
                    className="bg-transparent text-[11px] font-mono font-semibold text-slate-200 focus:outline-none cursor-pointer"
                  >
                    {SUPPORTED_LANGUAGES.map((opt) => (
                      <option key={opt.code} value={opt.code} className="bg-slate-900 text-slate-100">
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Rule Synthesizer */}
                <button
                  type="button"
                  onClick={onOpenRuleSynthesizer}
                  title={t.consoleNav.actions.ruleSynthesizer}
                  className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-900 hover:bg-slate-800 rounded-lg border border-slate-800 hover:border-slate-700 transition-colors whitespace-nowrap"
                >
                  <Terminal className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span className="hidden 2xl:inline">{t.consoleNav.actions.ruleSynthesizer}</span>
                </button>

                {/* Compliance Artifacts Vault Drawer */}
                {onOpenComplianceArtifacts && (
                  <button
                    type="button"
                    onClick={onOpenComplianceArtifacts}
                    title="Export encrypted SecNumCloud compliance archive (PQC certs, signed SBOMs, incident reports)"
                    className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-cyan-300 bg-slate-900 hover:bg-slate-800 rounded-lg border border-cyan-800/80 hover:border-cyan-600 transition-colors whitespace-nowrap"
                  >
                    <Archive className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span className="hidden 2xl:inline">Compliance Vault</span>
                  </button>
                )}

                {/* Export Report */}
                <button
                  type="button"
                  onClick={onOpenExportReport}
                  title={t.nav.exportReport}
                  className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-900 hover:bg-slate-800 rounded-lg border border-slate-800 hover:border-slate-700 transition-colors whitespace-nowrap"
                >
                  <FileText className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="hidden xl:inline">{t.nav.exportReport}</span>
                </button>

                {/* Single Primary CTA */}
                <button
                  type="button"
                  onClick={onTriggerThreatSweep}
                  disabled={isAnalyzing}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 active:bg-cyan-500 rounded-lg shadow-sm transition-colors disabled:opacity-50 whitespace-nowrap"
                >
                  <Sparkles className="w-3.5 h-3.5 shrink-0" />
                  <span>{isAnalyzing ? t.consoleNav.actions.analyzing : t.nav.threatSweep}</span>
                </button>
              </div>
            </>
          )}
        </header>

        {/* Main Workspace Container */}
        {children}
      </div>
    </div>
  );
};
