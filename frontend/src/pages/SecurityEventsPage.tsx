import React, { useCallback, useEffect, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { PageResponse, SecurityEvent } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  decisionVariant,
  inputCls,
  LoadingState,
  MethodPill,
  Modal,
  PageHeader,
} from '../components/ui';

export const SecurityEventsPage: React.FC = () => {
  const [data, setData] = useState<PageResponse<SecurityEvent> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [q, setQ] = useState('');
  const [decision, setDecision] = useState('');
  const [eventType, setEventType] = useState('');
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ page: String(page), size: '20' });
      if (q.trim()) params.set('q', q.trim());
      if (decision) params.set('decision', decision);
      if (eventType.trim()) params.set('eventType', eventType.trim());
      const res = await api.get<PageResponse<SecurityEvent>>(`/security/events?${params.toString()}`);
      setData(res.data);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [page, q, decision, eventType]);

  useEffect(() => {
    void load();
  }, [load]);

  const exportCsv = async () => {
    try {
      const params = new URLSearchParams();
      if (decision) params.set('decision', decision);
      if (eventType.trim()) params.set('eventType', eventType.trim());
      const res = await api.get(`/security/events/export?${params.toString()}`, { responseType: 'blob' });
      const url = URL.createObjectURL(res.data as Blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'zerogate-security-events.csv';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  return (
    <div>
      <PageHeader
        title="Security Events & Audit Trail"
        description="Searchable, append-only log of authentication, authorization, rate-limiting, and administrative events."
        actions={
          <Button variant="secondary" size="sm" onClick={() => void exportCsv()}>
            <Download className="w-3.5 h-3.5" /> Export CSV
          </Button>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}

      <Card className="p-3.5 mb-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
          <div className="relative md:col-span-2">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={q}
              onChange={(e) => { setQ(e.target.value); setPage(0); }}
              placeholder="Search path, reason, IP, or correlation ID..."
              className={`${inputCls} pl-9`}
            />
          </div>
          <select value={decision} onChange={(e) => { setDecision(e.target.value); setPage(0); }} className={inputCls}>
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
            <option value="RATE_LIMITED">RATE_LIMITED</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="WARNING">WARNING</option>
          </select>
          <input
            value={eventType}
            onChange={(e) => { setEventType(e.target.value); setPage(0); }}
            placeholder="Event type (e.g. AUTH_FAILURE)"
            className={`${inputCls} font-mono text-xs`}
          />
        </div>
      </Card>

      <Card className="overflow-hidden">
        {loading || !data ? (
          <LoadingState />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                  <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Timestamp</th>
                    <th className="py-2.5 px-4 font-medium">Decision</th>
                    <th className="py-2.5 px-4 font-medium">Event</th>
                    <th className="py-2.5 px-4 font-medium">Request</th>
                    <th className="py-2.5 px-4 font-medium">IP</th>
                    <th className="py-2.5 px-4 font-medium">Correlation ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.content.map((ev) => (
                    <tr key={ev.id} onClick={() => setSelected(ev)} className="hover:bg-slate-50 cursor-pointer">
                      <td className="py-2.5 px-4 whitespace-nowrap font-mono text-[11px] text-slate-500 tabular-nums">
                        {new Date(ev.createdAt).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <Badge variant={decisionVariant(ev.decision)} mono>{ev.decision}</Badge>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-800 whitespace-nowrap">{ev.eventType}</td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          {ev.httpMethod && <MethodPill method={ev.httpMethod} />}
                          <span className="font-mono text-slate-700 max-w-[260px] truncate">{ev.resource || '—'}</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-600">{ev.sourceIp || '—'}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500 whitespace-nowrap">{ev.correlationId}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between px-4 py-3 border-t border-[#E4E7EC] text-xs text-slate-600">
              <span>{data.totalElements.toLocaleString()} total records</span>
              <div className="flex gap-2">
                <Button variant="secondary" size="sm" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>Previous</Button>
                <span className="py-1.5 px-2 font-mono">Page {page + 1} / {Math.max(data.totalPages, 1)}</span>
                <Button variant="secondary" size="sm" disabled={page + 1 >= data.totalPages} onClick={() => setPage((p) => p + 1)}>Next</Button>
              </div>
            </div>
          </>
        )}
      </Card>

      <Modal open={!!selected} onClose={() => setSelected(null)} title="Security Event Detail" maxWidth="max-w-xl">
        {selected && (
          <div className="space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <Badge variant={decisionVariant(selected.decision)} mono>{selected.decision}</Badge>
              <code className="font-mono font-semibold text-slate-900">{selected.eventType}</code>
            </div>
            <div className="grid grid-cols-2 gap-3 bg-slate-50 border border-slate-200 rounded-md p-3">
              <div><span className="text-slate-500 block">Correlation ID</span><code className="font-mono">{selected.correlationId}</code></div>
              <div><span className="text-slate-500 block">Source IP</span><code className="font-mono">{selected.sourceIp || '—'}</code></div>
              <div className="col-span-2"><span className="text-slate-500 block">Resource</span><code className="font-mono">{selected.httpMethod} {selected.resource}</code></div>
              <div className="col-span-2"><span className="text-slate-500 block">Reason</span><span className="text-slate-800">{selected.reason || '—'}</span></div>
            </div>
            <div>
              <span className="text-slate-500 block mb-1">Sanitized Metadata</span>
              <pre className="p-3 rounded-md bg-[#0B1220] text-slate-100 font-mono text-[11px] overflow-x-auto">
                {JSON.stringify(selected.metadata, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};
