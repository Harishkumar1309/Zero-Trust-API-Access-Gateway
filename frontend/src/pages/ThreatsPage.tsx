import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Ban, ShieldAlert, Trash2 } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { BlockedIp, ThreatAlert } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  decisionVariant,
  Field,
  formatRelativeTime,
  inputCls,
  LoadingState,
  Modal,
  PageHeader,
} from '../components/ui';

export const ThreatsPage: React.FC = () => {
  const { user, loading: authLoading } = useAuth();
  const isPlatformAdmin = Array.isArray(user?.roles) && user.roles.includes('PLATFORM_ADMIN');
  const userId = user?.id ?? null;

  const [threats, setThreats] = useState<ThreatAlert[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIp[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [blockOpen, setBlockOpen] = useState(false);
  const [ipForm, setIpForm] = useState({ ipAddress: '', reason: '', durationMinutes: '60' });
  const requestIdRef = useRef(0);

  const load = useCallback(async () => {
    if (authLoading) return;
    const requestId = ++requestIdRef.current;

    if (!userId) {
      setThreats([]);
      setBlockedIps([]);
      setLoading(false);
      return;
    }

    setError(null);
    if (!isPlatformAdmin) {
      setBlockedIps([]);
    }

    try {
      if (isPlatformAdmin) {
        const [tRes, bRes] = await Promise.all([
          api.get<ThreatAlert[]>('/security/threats'),
          api.get<BlockedIp[]>('/security/blocked-ips'),
        ]);
        if (requestId !== requestIdRef.current) return;
        setThreats(tRes.data);
        setBlockedIps(bRes.data);
      } else {
        const tRes = await api.get<ThreatAlert[]>('/security/threats');
        if (requestId !== requestIdRef.current) return;
        setThreats(tRes.data);
        setBlockedIps([]);
      }
    } catch (err) {
      if (requestId !== requestIdRef.current) return;
      setError(getErrorMessage(err));
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [authLoading, userId, isPlatformAdmin]);

  useEffect(() => {
    if (authLoading) {
      setLoading(true);
      return;
    }
    setThreats([]);
    setBlockedIps([]);
    setBlockOpen(false);
    setLoading(true);
    void load();
    return () => {
      requestIdRef.current += 1;
    };
  }, [authLoading, userId, isPlatformAdmin, load]);

  const updateStatus = async (id: string, status: string) => {
    try {
      await api.patch(`/security/threats/${id}`, { status });
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const blockIp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isPlatformAdmin) return;
    try {
      await api.post('/security/blocked-ips', {
        ipAddress: ipForm.ipAddress.trim(),
        reason: ipForm.reason.trim(),
        durationMinutes: ipForm.durationMinutes ? Number(ipForm.durationMinutes) : null,
      });
      setBlockOpen(false);
      setIpForm({ ipAddress: '', reason: '', durationMinutes: '60' });
      setNotice('IP address blocked immediately across all gateway nodes.');
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const unblockIp = async (id: string) => {
    if (!isPlatformAdmin) return;
    try {
      await api.delete(`/security/blocked-ips/${id}`);
      setNotice('IP address unblocked.');
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  return (
    <div>
      <PageHeader
        title="Threat Detection & IP Blocking"
        description="Automated detections for repeated auth failures, invalid API keys, policy probing, and abnormal traffic spikes."
        actions={
          isPlatformAdmin ? (
            <Button variant="danger" onClick={() => setBlockOpen(true)}>
              <Ban className="w-4 h-4" /> Block IP Address
            </Button>
          ) : undefined
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      {loading ? (
        <LoadingState />
      ) : (
        <div className="space-y-5">
          <Card className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#E4E7EC] flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-600" />
              <h2 className="text-sm font-semibold text-slate-900">Threat Alerts ({threats.length})</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                  <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Severity</th>
                    <th className="py-2.5 px-4 font-medium">Threat Type</th>
                    <th className="py-2.5 px-4 font-medium">Source IP</th>
                    <th className="py-2.5 px-4 font-medium">Reason</th>
                    <th className="py-2.5 px-4 font-medium">Action</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium text-right">Review</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {threats.length === 0 ? (
                    <tr><td colSpan={7} className="py-10 text-center text-slate-500">No threat alerts detected.</td></tr>
                  ) : threats.map((t) => (
                    <tr key={t.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4"><Badge variant={decisionVariant(t.severity)} mono>{t.severity}</Badge></td>
                      <td className="py-2.5 px-4 font-mono text-slate-800">{t.threatType}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-700">{t.sourceIp || '—'}</td>
                      <td className="py-2.5 px-4 text-slate-600 max-w-[260px] truncate">{t.reason}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600">{t.responseAction}</td>
                      <td className="py-2.5 px-4"><Badge variant={decisionVariant(t.status)}>{t.status}</Badge></td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                        {t.status !== 'RESOLVED' && (
                          <Button variant="secondary" size="sm" onClick={() => void updateStatus(t.id, 'RESOLVED')}>Resolve</Button>
                        )}
                        {t.status === 'OPEN' && (
                          <Button variant="ghost" size="sm" onClick={() => void updateStatus(t.id, 'FALSE_POSITIVE')}>False Pos.</Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          {isPlatformAdmin && (
            <Card className="overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#E4E7EC]">
                <h2 className="text-sm font-semibold text-slate-900">Blocked IP Addresses ({blockedIps.length})</h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                    <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                      <th className="py-2.5 px-4 font-medium">IP Address</th>
                      <th className="py-2.5 px-4 font-medium">Reason</th>
                      <th className="py-2.5 px-4 font-medium">Expires</th>
                      <th className="py-2.5 px-4 font-medium">Created</th>
                      <th className="py-2.5 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {blockedIps.length === 0 ? (
                      <tr><td colSpan={5} className="py-8 text-center text-slate-500">No IP addresses are currently blocked.</td></tr>
                    ) : blockedIps.map((b) => (
                      <tr key={b.id}>
                        <td className="py-2.5 px-4 font-mono font-semibold text-rose-700">{b.ipAddress}</td>
                        <td className="py-2.5 px-4 text-slate-700">{b.reason}</td>
                        <td className="py-2.5 px-4 text-slate-500">{b.expiresAt ? new Date(b.expiresAt).toLocaleString() : 'Permanent'}</td>
                        <td className="py-2.5 px-4 text-slate-500">{formatRelativeTime(b.createdAt)}</td>
                        <td className="py-2.5 px-4 text-right">
                          <Button variant="secondary" size="sm" onClick={() => void unblockIp(b.id)}>
                            <Trash2 className="w-3.5 h-3.5" /> Unblock
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </div>
      )}

      {isPlatformAdmin && (
        <Modal open={blockOpen} onClose={() => setBlockOpen(false)} title="Block Source IP Address">
          <form onSubmit={blockIp} className="space-y-4">
            <Field label="IP Address">
              <input required value={ipForm.ipAddress} onChange={(e) => setIpForm({ ...ipForm, ipAddress: e.target.value })} className={`${inputCls} font-mono`} placeholder="203.0.113.99" />
            </Field>
            <Field label="Reason">
              <input required value={ipForm.reason} onChange={(e) => setIpForm({ ...ipForm, reason: e.target.value })} className={inputCls} placeholder="Repeated credential stuffing attempts" />
            </Field>
            <Field label="Duration (minutes, blank = permanent)">
              <input type="number" min={1} value={ipForm.durationMinutes} onChange={(e) => setIpForm({ ...ipForm, durationMinutes: e.target.value })} className={inputCls} />
            </Field>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" type="button" onClick={() => setBlockOpen(false)}>Cancel</Button>
              <Button variant="danger" type="submit">Block IP</Button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
};
