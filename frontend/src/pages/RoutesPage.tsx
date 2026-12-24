import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Route, ShieldCheck, Trash2 } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { GatewayRoute, Tenant } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  inputCls,
  LoadingState,
  MethodPill,
  Modal,
  PageHeader,
} from '../components/ui';

export const RoutesPage: React.FC = () => {
  const [routes, setRoutes] = useState<GatewayRoute[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [allowedHosts, setAllowedHosts] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<GatewayRoute | null>(null);
  const [form, setForm] = useState({
    tenantId: '',
    routeName: '',
    pathPattern: '/gateway/',
    targetUri: 'http://demo-users:8091',
    methods: 'GET, POST',
    enabled: true,
  });

  const load = useCallback(async () => {
    setError(null);
    try {
      const [rRes, tRes, hRes] = await Promise.all([
        api.get<GatewayRoute[]>('/routes'),
        api.get<Tenant[]>('/tenants'),
        api.get<{ allowedHosts: string[] }>('/routes/allowed-hosts'),
      ]);
      setRoutes(rRes.data);
      setTenants(tRes.data);
      setAllowedHosts(hRes.data.allowedHosts || []);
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
    setError(null);
    const payload = {
      tenantId: form.tenantId,
      routeName: form.routeName.trim(),
      pathPattern: form.pathPattern.trim(),
      targetUri: form.targetUri.trim(),
      allowedMethods: form.methods.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
      enabled: form.enabled,
    };
    try {
      if (editing) {
        await api.put(`/routes/${editing.id}`, payload);
        setNotice('Gateway route updated and propagated.');
      } else {
        await api.post('/routes', payload);
        setNotice('Gateway route registered and propagated.');
      }
      setOpen(false);
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const remove = async (r: GatewayRoute) => {
    if (!confirm(`Delete route '${r.routeName}'?`)) return;
    try {
      await api.delete(`/routes/${r.id}`);
      setNotice(`Route '${r.routeName}' deleted.`);
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  return (
    <div>
      <PageHeader
        title="Gateway Routes"
        description="Approved upstream routing table protected by strict SSRF host allowlisting and metadata-endpoint blocking."
        actions={
          <Button onClick={() => {
            setEditing(null);
            setForm({ tenantId: tenants[0]?.id || '', routeName: '', pathPattern: '/gateway/', targetUri: 'http://demo-users:8091', methods: 'GET, POST', enabled: true });
            setOpen(true);
          }}>
            <Plus className="w-4 h-4" /> Register Route
          </Button>
        }
      />

      {allowedHosts.length > 0 && (
        <div className="mb-4 px-3.5 py-2.5 rounded-md bg-blue-50/70 border border-blue-200 flex flex-wrap items-center gap-2 text-xs text-blue-900">
          <ShieldCheck className="w-4 h-4 text-blue-700 shrink-0" />
          <span className="font-medium">Approved upstream hosts (SSRF allowlist):</span>
          {allowedHosts.map((h) => (
            <code key={h} className="px-1.5 py-0.5 bg-white border border-blue-200 rounded font-mono text-[11px]">{h}</code>
          ))}
        </div>
      )}

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      {loading ? (
        <LoadingState />
      ) : routes.length === 0 ? (
        <Card>
          <EmptyState icon={<Route className="w-5 h-5" />} title="No routes registered" description="Register a protected upstream service under /gateway/**." />
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Route Name</th>
                  <th className="py-2.5 px-4 font-medium">Gateway Path</th>
                  <th className="py-2.5 px-4 font-medium">Upstream Target</th>
                  <th className="py-2.5 px-4 font-medium">Methods</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {routes.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900">{r.routeName}</div>
                      <div className="text-[11px] text-slate-500">{r.tenantName}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-800">{r.pathPattern}</td>
                    <td className="py-3 px-4 font-mono text-slate-600">{r.targetUri}</td>
                    <td className="py-3 px-4">
                      <div className="flex flex-wrap gap-1">
                        {r.allowedMethods.map((m) => <MethodPill key={m} method={m} />)}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <Badge variant={r.enabled ? 'allow' : 'neutral'}>{r.enabled ? 'Active' : 'Disabled'}</Badge>
                    </td>
                    <td className="py-3 px-4 text-right space-x-1 whitespace-nowrap">
                      <Button variant="secondary" size="sm" onClick={() => {
                        setEditing(r);
                        setForm({
                          tenantId: r.tenantId,
                          routeName: r.routeName,
                          pathPattern: r.pathPattern,
                          targetUri: r.targetUri,
                          methods: r.allowedMethods.join(', '),
                          enabled: r.enabled,
                        });
                        setOpen(true);
                      }}>Edit</Button>
                      <Button variant="ghost" size="sm" onClick={() => void remove(r)}>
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

      <Modal open={open} onClose={() => setOpen(false)} title={editing ? 'Edit Route' : 'Register Gateway Route'}>
        <form onSubmit={submit} className="space-y-4">
          {!editing && (
            <Field label="Tenant">
              <select value={form.tenantId} onChange={(e) => setForm({ ...form, tenantId: e.target.value })} className={inputCls}>
                {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
            </Field>
          )}
          <Field label="Route Name">
            <input required value={form.routeName} onChange={(e) => setForm({ ...form, routeName: e.target.value })} className={inputCls} />
          </Field>
          <Field label="Path Pattern" hint="Must start with /gateway/">
            <input required value={form.pathPattern} onChange={(e) => setForm({ ...form, pathPattern: e.target.value })} className={`${inputCls} font-mono`} />
          </Field>
          <Field label="Upstream Target URI" hint="Validated against server-side SSRF host allowlist.">
            <input required value={form.targetUri} onChange={(e) => setForm({ ...form, targetUri: e.target.value })} className={`${inputCls} font-mono`} />
          </Field>
          <Field label="Allowed HTTP Methods">
            <input required value={form.methods} onChange={(e) => setForm({ ...form, methods: e.target.value })} className={`${inputCls} font-mono`} />
          </Field>
          <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
            <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
            Route Enabled
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit">{editing ? 'Update Route' : 'Register Route'}</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
