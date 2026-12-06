import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Lock,
  Pause,
  Play,
  Search,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

export type OpenStackAuditService = 'NOVA' | 'NEUTRON';
export type OpenStackAuditSeverity = 'CRITICAL' | 'WARNING' | 'AUDIT';

interface OpenStackAuditLogEvent {
  id: string;
  timestampZ: string;
  service: OpenStackAuditService;
  component: string;
  severity: OpenStackAuditSeverity;
  httpMethod: 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  httpStatus: number;
  endpoint: string;
  action: string;
  requestId: string;
  tenantName: string;
  actor: string;
  sourceIp: string;
  mtlsPrincipal: string;
  tlsCipher: string;
  summary: string;
}

interface OpenStackRecentLogEventsViewerProps {
  clusterId: string;
  tenantNames: string[];
  isPolling: boolean;
}

interface AuditTemplate {
  service: OpenStackAuditService;
  component: string;
  severity: OpenStackAuditSeverity;
  httpMethod: 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  httpStatus: number;
  endpoint: string;
  action: string;
  actor: string;
  summary: (tenant: string) => string;
}

const AUDIT_TEMPLATES: AuditTemplate[] = [
  {
    service: 'NEUTRON',
    component: 'neutron-server',
    severity: 'CRITICAL',
    httpMethod: 'POST',
    httpStatus: 403,
    endpoint: '/v2.0/security-group-rules',
    action: 'network.security_group_rule.create.denied',
    actor: 'svc-ci-deployer@keystone',
    summary: (tenant) =>
      `Blocked unrestricted 0.0.0.0/0 TCP/22 ingress mutation on tenant ${tenant} — mTLS policy guard enforced`,
  },
  {
    service: 'NOVA',
    component: 'nova-api',
    severity: 'WARNING',
    httpMethod: 'POST',
    httpStatus: 202,
    endpoint: '/v2.1/servers/action#os-migrateLive',
    action: 'compute.instance.live_migration.start',
    actor: 'ops-sre-automation@keystone',
    summary: (tenant) =>
      `Initiated TLS 1.3 encrypted KVM live migration for ${tenant} NFV workload across AZ-1 → AZ-2`,
  },
  {
    service: 'NEUTRON',
    component: 'ovn-northd',
    severity: 'AUDIT',
    httpMethod: 'PUT',
    httpStatus: 200,
    endpoint: '/v2.0/ports/binding-sriov',
    action: 'network.port.sriov_vf.rebind',
    actor: 'cnf-orchestrator@keystone',
    summary: (tenant) =>
      `Bound SR-IOV VF trunk port (VLAN 2410) for ${tenant} UPF data plane; OVN SB revision converged`,
  },
  {
    service: 'NOVA',
    component: 'nova-conductor',
    severity: 'CRITICAL',
    httpMethod: 'POST',
    httpStatus: 409,
    endpoint: '/v2.1/os-quota-sets/force-update',
    action: 'compute.quota.override.conflict',
    actor: 'tenant-admin-api@keystone',
    summary: (tenant) =>
      `Rejected RAM quota override exceeding compute host NUMA headroom on ${tenant} (HTTP 409 Conflict)`,
  },
  {
    service: 'NOVA',
    component: 'nova-scheduler',
    severity: 'AUDIT',
    httpMethod: 'POST',
    httpStatus: 202,
    endpoint: '/v2.1/servers',
    action: 'compute.instance.boot.encrypted_ephemeral',
    actor: 'barbican-nova-agent@keystone',
    summary: (tenant) =>
      `Scheduled pinned-vCPU instance for ${tenant} with Barbican AES-XTS-512 ephemeral disk encryption`,
  },
  {
    service: 'NEUTRON',
    component: 'neutron-ovn-metadata',
    severity: 'WARNING',
    httpMethod: 'PATCH',
    httpStatus: 200,
    endpoint: '/v2.0/routers/evpn-bgp-peer',
    action: 'network.router.bgp_evpn.peer_update',
    actor: 'netops-controller@keystone',
    summary: (tenant) =>
      `Updated EVPN-VXLAN BGP peer state for ${tenant} external gateway; verified OVN RBAC mTLS chassis cert`,
  },
  {
    service: 'NOVA',
    component: 'nova-api',
    severity: 'WARNING',
    httpMethod: 'DELETE',
    httpStatus: 204,
    endpoint: '/v2.1/servers/evacuate-fence',
    action: 'compute.host.fence.evacuate',
    actor: 'pacemaker-ha-fence@keystone',
    summary: (tenant) =>
      `Fenced degraded hypervisor lease and queued HA evacuation for ${tenant} signaling instances`,
  },
  {
    service: 'NEUTRON',
    component: 'neutron-server',
    severity: 'CRITICAL',
    httpMethod: 'DELETE',
    httpStatus: 403,
    endpoint: '/v2.0/floatingips/protected-vip',
    action: 'network.floatingip.delete.blocked',
    actor: 'external-token-user@keystone',
    summary: (tenant) =>
      `Denied unauthorized deletion of protected carrier Diameter VIP on ${tenant} (RBAC + X.509 CN mismatch)`,
  },
];

function buildAuditEvent(
  clusterId: string,
  tenantNames: string[],
  seq: number,
  offsetSec = 0
): OpenStackAuditLogEvent {
  const tpl = AUDIT_TEMPLATES[seq % AUDIT_TEMPLATES.length];
  const tenants = tenantNames.length > 0 ? tenantNames : ['Telco-5G-Core', 'Sovereign-FinOps'];
  const tenantName = tenants[seq % tenants.length];
  const reqHex = ((seq * 2654435761) >>> 0).toString(16).padStart(8, '0');
  const subnetOctet = clusterId === 'eu-sovereign-telco' ? 14 : clusterId === 'ovh-gra11' ? 28 : 42;
  const serviceSlug = tpl.service === 'NOVA' ? 'nova-api' : 'neutron-server';

  return {
    id: `os-audit-${clusterId}-${seq}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestampZ: formatZuluTime(new Date(Date.now() - offsetSec * 1000)),
    service: tpl.service,
    component: tpl.component,
    severity: tpl.severity,
    httpMethod: tpl.httpMethod,
    httpStatus: tpl.httpStatus,
    endpoint: tpl.endpoint,
    action: tpl.action,
    requestId: `req-${reqHex}-${(1000 + (seq % 8999)).toString()}`,
    tenantName,
    actor: tpl.actor,
    sourceIp: `10.${subnetOctet}.${4 + (seq % 12)}.${20 + (seq % 180)}`,
    mtlsPrincipal: `spiffe://aegiscore.internal/ns/openstack/sa/${serviceSlug}`,
    tlsCipher: seq % 2 === 0 ? 'TLS 1.3 · X25519MLKEM768 · AES_256_GCM' : 'TLS 1.3 · X25519 · AES_256_GCM',
    summary: tpl.summary(tenantName),
  };
}

function createInitialLogs(clusterId: string, tenantNames: string[]): OpenStackAuditLogEvent[] {
  return Array.from({ length: 10 }, (_, idx) =>
    buildAuditEvent(clusterId, tenantNames, idx, idx * 14)
  );
}

export const OpenStackRecentLogEventsViewer: React.FC<OpenStackRecentLogEventsViewerProps> = ({
  clusterId,
  tenantNames,
  isPolling,
}) => {
  const [logs, setLogs] = useState<OpenStackAuditLogEvent[]>(() =>
    createInitialLogs(clusterId, tenantNames)
  );
  const [serviceFilter, setServiceFilter] = useState<'ALL' | OpenStackAuditService>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | OpenStackAuditSeverity>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [streamPaused, setStreamPaused] = useState(false);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const seqRef = useRef(10);
  const tenantNamesRef = useRef<string[]>(tenantNames);
  tenantNamesRef.current = tenantNames;

  // Reset only when switching OpenStack clusters
  useEffect(() => {
    seqRef.current = 10;
    setLogs(createInitialLogs(clusterId, tenantNamesRef.current));
    setSelectedEventId(null);
  }, [clusterId]);

  // Real-time stream of Nova & Neutron audit events
  useEffect(() => {
    if (!isPolling || streamPaused) return;
    const timer = window.setInterval(() => {
      const next = buildAuditEvent(clusterId, tenantNamesRef.current, seqRef.current++, 0);
      setLogs((prev) => [next, ...prev].slice(0, 60));
    }, 4000);
    return () => window.clearInterval(timer);
  }, [isPolling, streamPaused, clusterId]);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((ev) => {
      if (serviceFilter !== 'ALL' && ev.service !== serviceFilter) return false;
      if (severityFilter !== 'ALL' && ev.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        ev.requestId.toLowerCase().includes(q) ||
        ev.action.toLowerCase().includes(q) ||
        ev.tenantName.toLowerCase().includes(q) ||
        ev.component.toLowerCase().includes(q) ||
        ev.summary.toLowerCase().includes(q) ||
        ev.sourceIp.includes(q)
      );
    });
  }, [logs, serviceFilter, severityFilter, searchQuery]);

  const criticalCount = useMemo(
    () => logs.filter((l) => l.severity === 'CRITICAL').length,
    [logs]
  );

  const selectedEvent = useMemo(
    () => logs.find((l) => l.id === selectedEventId) ?? null,
    [logs, selectedEventId]
  );

  const handleExportAuditJson = () => {
    const payload = {
      schema: 'CADF-OpenStack-Audit-v1',
      exportedAt: new Date().toISOString(),
      clusterId,
      eventCount: filteredLogs.length,
      events: filteredLogs,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `openstack-nova-neutron-audit-${clusterId}-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const severityStyle = (sev: OpenStackAuditSeverity) => {
    switch (sev) {
      case 'CRITICAL':
        return 'text-rose-300 font-semibold';
      case 'WARNING':
        return 'text-amber-300 font-semibold';
      case 'AUDIT':
        return 'text-emerald-300';
    }
  };

  return (
    <div className="pt-4 border-t border-slate-800 space-y-3.5">
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                criticalCount > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {criticalCount > 0
                ? `${criticalCount} Critical API Events Buffered`
                : 'No Critical API Rejections'}
            </span>
            <span aria-hidden="true">·</span>
            <span>CADF Audit Stream (Nova · Neutron)</span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1 text-cyan-300">
              <Lock className="w-3 h-3" />
              <span>mTLS X.509 SVID Verified</span>
            </span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Recent OpenStack Log Events — Nova &amp; Neutron API Audit Stream</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setStreamPaused((p) => !p)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {streamPaused ? (
              <Play className="w-3 h-3 text-emerald-400" />
            ) : (
              <Pause className="w-3 h-3 text-amber-400" />
            )}
            <span>{streamPaused ? 'Resume Stream' : 'Pause Stream'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportAuditJson}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3 h-3 text-slate-400" />
            <span>Export Audit JSON</span>
          </button>
        </div>
      </div>

      {/* Filters & Search */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="Filter OpenStack audit logs by service"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              [
                { id: 'ALL', label: 'All Services' },
                { id: 'NOVA', label: 'Nova' },
                { id: 'NEUTRON', label: 'Neutron' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setServiceFilter(tab.id)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  serviceFilter === tab.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div
            role="group"
            aria-label="Filter OpenStack audit logs by severity"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              [
                { id: 'ALL', label: 'All Levels' },
                { id: 'CRITICAL', label: 'Critical' },
                { id: 'WARNING', label: 'Warning' },
                { id: 'AUDIT', label: 'Audit' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSeverityFilter(tab.id)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  severityFilter === tab.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="relative w-full lg:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search req-id, action, tenant, IP..."
            aria-label="Search OpenStack audit log events"
            className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-200 placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Scrollable Log Viewer + Optional Selected Event Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div
          className={`${
            selectedEvent ? 'xl:col-span-8' : 'xl:col-span-12'
          } rounded-lg bg-slate-950/70 border border-slate-800 overflow-hidden`}
        >
          <div className="max-h-[280px] overflow-y-auto divide-y divide-slate-800/75 font-mono text-[11.5px]">
            {filteredLogs.length === 0 ? (
              <div className="py-8 px-4 text-center space-y-2">
                <div className="text-xs text-slate-300 font-sans">
                  No Nova or Neutron audit events match the active filters.
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setServiceFilter('ALL');
                    setSeverityFilter('ALL');
                    setSearchQuery('');
                  }}
                  className="px-3 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-[11px] text-cyan-200 cursor-pointer"
                >
                  Reset Log Filters
                </button>
              </div>
            ) : (
              filteredLogs.map((ev) => {
                const isSelected = selectedEvent?.id === ev.id;
                return (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => setSelectedEventId(isSelected ? null : ev.id)}
                    className={`w-full text-left px-3.5 py-2.5 transition-colors cursor-pointer grid grid-cols-1 lg:grid-cols-12 gap-2 items-center ${
                      isSelected ? 'bg-slate-900 text-slate-100' : 'hover:bg-slate-900/70'
                    }`}
                  >
                    <div className="lg:col-span-3 flex flex-wrap items-center gap-2">
                      <span className="text-slate-500 tabular-nums">{ev.timestampZ}</span>
                      <span
                        className={
                          ev.service === 'NOVA'
                            ? 'text-cyan-300 font-semibold'
                            : 'text-violet-300 font-semibold'
                        }
                      >
                        {ev.service}
                      </span>
                      <span className={severityStyle(ev.severity)}>{ev.severity}</span>
                    </div>

                    <div className="lg:col-span-3 flex items-center gap-1.5 text-slate-300 truncate">
                      <span
                        className={`tabular-nums font-semibold ${
                          ev.httpStatus >= 400 ? 'text-rose-300' : 'text-emerald-300'
                        }`}
                      >
                        {ev.httpMethod} {ev.httpStatus}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="truncate text-slate-200">{ev.tenantName}</span>
                    </div>

                    <div className="lg:col-span-4 text-slate-400 font-sans text-[11.5px] leading-snug truncate">
                      {ev.summary}
                    </div>

                    <div className="lg:col-span-2 flex lg:justify-end items-center text-[10.5px] text-slate-500 tabular-nums truncate">
                      {ev.requestId}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Selected CADF & mTLS Inspector */}
        {selectedEvent && (
          <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-3 font-mono text-[11px]">
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div className="flex items-center gap-1.5 text-slate-100 font-semibold">
                {selectedEvent.severity === 'CRITICAL' ? (
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                )}
                <span>Audit Event Inspector</span>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEventId(null)}
                aria-label="Close audit event inspector"
                className="text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-1.5 text-slate-300">
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Request ID</span>
                <span className="text-cyan-300 tabular-nums">{selectedEvent.requestId}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Daemon / Action</span>
                <span className="text-slate-100 truncate">{selectedEvent.component}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Endpoint</span>
                <span className="text-slate-200 truncate">{selectedEvent.endpoint}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Actor / Source</span>
                <span className="text-slate-200 truncate">
                  {selectedEvent.actor} ({selectedEvent.sourceIp})
                </span>
              </div>
              <div className="pt-1.5 border-t border-slate-800/80 space-y-1">
                <div className="text-slate-500">mTLS Workload SVID</div>
                <div className="text-emerald-300 break-all">{selectedEvent.mtlsPrincipal}</div>
                <div className="text-slate-400">{selectedEvent.tlsCipher}</div>
              </div>
            </div>

            <p className="pt-2 border-t border-slate-800/80 font-sans text-xs text-slate-300 leading-relaxed">
              {selectedEvent.summary}
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
