import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  Building2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Timer,
} from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { DashboardOverview, TrafficPoint } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  decisionVariant,
  EmptyState,
  formatRelativeTime,
  LoadingState,
  MethodPill,
  PageHeader,
} from '../components/ui';

interface MethodStat { method: string; count: number }
interface EventTypeStat { eventType: string; count: number }
interface TopClient { clientId: string; clientName: string; clientIdentifier: string; requests: number; rejected: number }

export const OverviewPage: React.FC = () => {
  const [hours, setHours] = useState(24);
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [series, setSeries] = useState<TrafficPoint[]>([]);
  const [methods, setMethods] = useState<MethodStat[]>([]);
  const [eventDist, setEventDist] = useState<EventTypeStat[]>([]);
  const [topClients, setTopClients] = useState<TopClient[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [ovRes, trRes, thRes, clRes] = await Promise.all([
        api.get<DashboardOverview>(`/dashboard/overview?hours=${hours}`),
        api.get<{ series: TrafficPoint[]; methods: MethodStat[] }>(`/dashboard/traffic?hours=${hours}`),
        api.get<{ distribution: EventTypeStat[] }>(`/dashboard/threat-summary?hours=${Math.max(hours, 168)}`),
        api.get<TopClient[]>(`/dashboard/top-clients?hours=${hours}`),
      ]);
      setOverview(ovRes.data);
      setSeries(trRes.data.series);
      setMethods(trRes.data.methods);
      setEventDist(thRes.data.distribution);
      setTopClients(clRes.data);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to load dashboard telemetry'));
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const methodColors: Record<string, string> = {
    GET: '#059669',
    POST: '#1D4ED8',
    PUT: '#D97706',
    PATCH: '#7C3AED',
    DELETE: '#DC2626',
  };

  return (
    <div>
      <PageHeader
        title="Security Overview"
        description="Real-time Zero-Trust gateway decisions, traffic patterns, and threat posture."
        actions={
          <>
            <select
              value={hours}
              onChange={(e) => setHours(Number(e.target.value))}
              aria-label="Time range"
              className="px-3 py-1.5 text-xs font-medium bg-white border border-[#D0D5DD] rounded-md text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
            >
              <option value={12}>Last 12 hours</option>
              <option value={24}>Last 24 hours</option>
              <option value={72}>Last 3 days</option>
              <option value={168}>Last 7 days</option>
            </select>
            <Button variant="secondary" size="sm" onClick={() => void loadAll()}>
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </Button>
          </>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}

      {loading || !overview ? (
        <LoadingState label="Fetching live gateway analytics..." />
      ) : (
        <div className="space-y-5">
          {/* KPI Strip */}
          <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-3">
            {[
              { label: 'Total Requests', value: overview.totalRequests, icon: Activity, tone: 'text-slate-900' },
              { label: 'Allowed', value: overview.allowedRequests, icon: ShieldCheck, tone: 'text-emerald-700' },
              { label: 'Denied', value: overview.deniedRequests, icon: ShieldX, tone: 'text-red-700' },
              { label: 'Rate Limited', value: overview.rateLimitedRequests, icon: Timer, tone: 'text-amber-700' },
              { label: 'Active Clients', value: overview.activeClients, icon: KeyRound, tone: 'text-blue-700' },
              { label: 'Active Tenants', value: overview.activeTenants, icon: Building2, tone: 'text-slate-800' },
              { label: 'Open Alerts', value: overview.openThreats, icon: ShieldAlert, tone: overview.openThreats > 0 ? 'text-rose-700' : 'text-slate-800' },
            ].map((kpi) => (
              <Card key={kpi.label} className="p-3.5">
                <div className="flex items-center justify-between text-slate-500 mb-2">
                  <span className="text-[11px] font-medium uppercase tracking-wide">{kpi.label}</span>
                  <kpi.icon className="w-3.5 h-3.5 text-slate-400" />
                </div>
                <div className={`text-2xl font-semibold tabular-nums tracking-tight ${kpi.tone}`}>
                  {kpi.value.toLocaleString()}
                </div>
              </Card>
            ))}
          </div>

          {/* Primary Traffic Chart + Method Breakdown */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <Card className="xl:col-span-2 p-5">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">API Traffic &amp; Access Decisions</h2>
                  <p className="text-xs text-slate-500">Hourly gateway evaluation volume (UTC)</p>
                </div>
                <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-600 shrink-0">
                  <span className="flex items-center gap-1 whitespace-nowrap"><i className="w-2 h-2 rounded-full bg-emerald-600 inline-block" /> Allowed</span>
                  <span className="flex items-center gap-1 whitespace-nowrap"><i className="w-2 h-2 rounded-full bg-red-600 inline-block" /> Denied</span>
                  <span className="flex items-center gap-1 whitespace-nowrap"><i className="w-2 h-2 rounded-full bg-amber-500 inline-block" /> Rate Ltd</span>
                </div>
              </div>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={series} margin={{ top: 5, right: 8, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                    <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#64748B' }} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#64748B' }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{ background: '#0B1220', border: '1px solid #1E2A40', borderRadius: 6, color: '#F8FAFC', fontSize: 12 }}
                    />
                    <Area type="monotone" dataKey="allowed" stroke="#059669" fill="#059669" fillOpacity={0.14} strokeWidth={2} name="Allowed" />
                    <Area type="monotone" dataKey="denied" stroke="#DC2626" fill="#DC2626" fillOpacity={0.12} strokeWidth={2} name="Denied" />
                    <Area type="monotone" dataKey="rateLimited" stroke="#D97706" fill="#D97706" fillOpacity={0.1} strokeWidth={1.5} name="Rate Limited" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card className="p-5">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-900">Distribution by HTTP Method</h2>
                <p className="text-xs text-slate-500">Protected requests evaluated in window</p>
              </div>
              {methods.length === 0 ? (
                <EmptyState icon={<Activity className="w-4 h-4" />} title="No traffic yet" description="Send requests through /gateway/* to populate method analytics." />
              ) : (
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={methods} layout="vertical" margin={{ top: 0, right: 16, left: 0, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" horizontal={false} />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#64748B' }} axisLine={false} tickLine={false} />
                      <YAxis type="category" dataKey="method" width={58} tick={{ fontSize: 11, fill: '#334155', fontFamily: 'JetBrains Mono' }} axisLine={false} tickLine={false} />
                      <Tooltip />
                      <Bar dataKey="count" radius={[0, 4, 4, 0]} name="Requests">
                        {methods.map((entry) => (
                          <Cell key={entry.method} fill={methodColors[entry.method] || '#334155'} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </Card>
          </div>

          {/* Event Distribution + Top Clients */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="p-5">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-900">Security Event Distribution</h2>
                <p className="text-xs text-slate-500">Breakdown by audit event classification</p>
              </div>
              {eventDist.length === 0 ? (
                <EmptyState icon={<ShieldCheck className="w-4 h-4" />} title="No events recorded" description="Audit events will appear as traffic and admin actions occur." />
              ) : (
                <div className="space-y-2.5">
                  {eventDist.map((item) => {
                    const max = eventDist[0]?.count || 1;
                    const pct = Math.max(4, Math.round((item.count / max) * 100));
                    return (
                      <div key={item.eventType} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono text-slate-700">{item.eventType}</span>
                          <span className="font-semibold tabular-nums text-slate-900">{item.count}</span>
                        </div>
                        <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
                          <div className="h-full bg-[#1D4ED8] rounded-full" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>

            <Card className="p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Top API Clients by Traffic</h2>
                  <p className="text-xs text-slate-500">Most active registered clients</p>
                </div>
                <Link to="/clients" className="text-xs font-medium text-blue-700 hover:underline">
                  Manage clients
                </Link>
              </div>
              {topClients.length === 0 ? (
                <EmptyState icon={<KeyRound className="w-4 h-4" />} title="No client traffic" description="Issue an API key and invoke a gateway route to view client usage." />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-[11px] uppercase tracking-wide text-slate-500">
                        <th className="py-2 pr-3 font-medium">Client</th>
                        <th className="py-2 px-3 font-medium text-right">Requests</th>
                        <th className="py-2 pl-3 font-medium text-right">Rejected</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {topClients.map((c) => (
                        <tr key={c.clientId}>
                          <td className="py-2.5 pr-3">
                            <div className="font-medium text-slate-900">{c.clientName}</div>
                            <div className="font-mono text-[11px] text-slate-500">{c.clientIdentifier}</div>
                          </td>
                          <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-800">{c.requests}</td>
                          <td className="py-2.5 pl-3 text-right font-mono tabular-nums text-red-700">{c.rejected}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>

          {/* Recent Security Events */}
          <Card>
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#E4E7EC]">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Recent Security Events</h2>
                <p className="text-xs text-slate-500">Latest append-only audit trail entries</p>
              </div>
              <Link to="/events" className="text-xs font-medium text-blue-700 hover:underline">
                View all events
              </Link>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                  <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Decision</th>
                    <th className="py-2.5 px-4 font-medium">Event Type</th>
                    <th className="py-2.5 px-4 font-medium">Request</th>
                    <th className="py-2.5 px-4 font-medium">Reason</th>
                    <th className="py-2.5 px-4 font-medium">Source IP</th>
                    <th className="py-2.5 px-4 font-medium text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {overview.recentEvents.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-slate-500">
                        No recent security events yet.
                      </td>
                    </tr>
                  ) : (
                    overview.recentEvents.map((ev) => (
                      <tr key={ev.id} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <Badge variant={decisionVariant(ev.decision)} mono>{ev.decision}</Badge>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{ev.eventType}</td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            {ev.httpMethod && <MethodPill method={ev.httpMethod} />}
                            <span className="font-mono text-slate-700 max-w-[240px] truncate">{ev.resource || '—'}</span>
                          </div>
                        </td>
                        <td className="py-2.5 px-4 text-slate-600 max-w-[280px] truncate">{ev.reason || '—'}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{ev.sourceIp || '—'}</td>
                        <td className="py-2.5 px-4 text-right text-slate-500 whitespace-nowrap tabular-nums">
                          {formatRelativeTime(ev.createdAt)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
};
