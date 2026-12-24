import React, { useCallback, useEffect, useState } from 'react';
import { Gauge, Plus, Trash2 } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { ApiClient, GatewayRoute, RateLimitConfig, Tenant } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  inputCls,
  LoadingState,
  Modal,
  PageHeader,
} from '../components/ui';

export const RateLimitsPage: React.FC = () => {
  const [configs, setConfigs] = useState<RateLimitConfig[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [clients, setClients] = useState<ApiClient[]>([]);
  const [routes, setRoutes] = useState<GatewayRoute[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({
    tenantId: '',
    clientId: '',
    routeId: '',
    requestsPerWindow: 60,
    windowSeconds: 60,
    burstCapacity: 80,
  });

  const load = useCallback(async () => {
    setError(null);
    try {
      const [rlRes, tRes, cRes, rRes] = await Promise.all([
        api.get<RateLimitConfig[]>('/rate-limits'),
        api.get<Tenant[]>('/tenants'),
        api.get<ApiClient[]>('/clients'),
        api.get<GatewayRoute[]>('/routes'),
      ]);
      setConfigs(rlRes.data);
      setTenants(tRes.data);
      setClients(cRes.data);
      setRoutes(rRes.data);
      if (tRes.data.length > 0 && !form.tenantId) {
        setForm((prev) => ({ ...prev, tenantId: tRes.data[0].id }));
      }
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [form.tenantId]);

  useEffect(() => {
    void load();
  }, [load]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/rate-limits', {
        tenantId: form.tenantId,
        clientId: form.clientId || null,
        routeId: form.routeId || null,
        requestsPerWindow: Number(form.requestsPerWindow),
        windowSeconds: Number(form.windowSeconds),
        burstCapacity: Number(form.burstCapacity),
        enabled: true,
      });
      setOpen(false);
      setNotice('Distributed token-bucket rate limit saved and synced to Redis.');
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const remove = async (id: string) => {
    try {
      await api.delete(`/rate-limits/${id}`);
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  return (
    <div>
      <PageHeader
        title="Distributed Rate Limiting"
        description="Atomic Redis Lua token-bucket limits enforced fail-closed across tenant, client, and route scopes."
        actions={
          <Button onClick={() => setOpen(true)}>
            <Plus className="w-4 h-4" /> Add Rule
          </Button>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      {loading ? (
        <LoadingState />
      ) : configs.length === 0 ? (
        <Card>
          <EmptyState icon={<Gauge className="w-5 h-5" />} title="No custom limits configured" description="Default global token bucket applies until you define tenant, client, or route rules." />
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Tenant</th>
                  <th className="py-2.5 px-4 font-medium">Client Scope</th>
                  <th className="py-2.5 px-4 font-medium">Route Scope</th>
                  <th className="py-2.5 px-4 font-medium">Quota</th>
                  <th className="py-2.5 px-4 font-medium">Burst</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {configs.map((rl) => (
                  <tr key={rl.id}>
                    <td className="py-3 px-4 font-medium text-slate-900">{rl.tenantName}</td>
                    <td className="py-3 px-4 text-slate-600">{rl.clientName || 'All clients'}</td>
                    <td className="py-3 px-4 text-slate-600">{rl.routeName || 'All routes'}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-900">{rl.requestsPerWindow} / {rl.windowSeconds}s</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-700">{rl.burstCapacity}</td>
                    <td className="py-3 px-4"><Badge variant={rl.enabled ? 'allow' : 'neutral'}>{rl.enabled ? 'Active' : 'Disabled'}</Badge></td>
                    <td className="py-3 px-4 text-right">
                      <Button variant="ghost" size="sm" onClick={() => void remove(rl.id)}>
                        <Trash2 className="w-3.5 h-3.5 text-red-600" />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Modal open={open} onClose={() => setOpen(false)} title="Create Rate Limit Rule">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Tenant">
            <select value={form.tenantId} onChange={(e) => setForm({ ...form, tenantId: e.target.value })} className={inputCls}>
              {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="API Client (optional)">
              <select value={form.clientId} onChange={(e) => setForm({ ...form, clientId: e.target.value })} className={inputCls}>
                <option value="">All clients</option>
                {clients.filter((c) => c.tenantId === form.tenantId).map((c) => (
                  <option key={c.id} value={c.id}>{c.clientName}</option>
                ))}
              </select>
            </Field>
            <Field label="Route (optional)">
              <select value={form.routeId} onChange={(e) => setForm({ ...form, routeId: e.target.value })} className={inputCls}>
                <option value="">All routes</option>
                {routes.filter((r) => r.tenantId === form.tenantId).map((r) => (
                  <option key={r.id} value={r.id}>{r.routeName}</option>
                ))}
              </select>
            </Field>
          </div>
          <div className="grid grid-cols-3 gap-3">
            <Field label="Requests">
              <input type="number" min={1} value={form.requestsPerWindow} onChange={(e) => setForm({ ...form, requestsPerWindow: Number(e.target.value) })} className={`${inputCls} font-mono`} />
            </Field>
            <Field label="Window (s)">
              <input type="number" min={1} value={form.windowSeconds} onChange={(e) => setForm({ ...form, windowSeconds: Number(e.target.value) })} className={`${inputCls} font-mono`} />
            </Field>
            <Field label="Burst Cap">
              <input type="number" min={1} value={form.burstCapacity} onChange={(e) => setForm({ ...form, burstCapacity: Number(e.target.value) })} className={`${inputCls} font-mono`} />
            </Field>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit">Save Rule</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
