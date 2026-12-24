import React, { useCallback, useEffect, useState } from 'react';
import { Building2, Plus, Users } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { Tenant, TenantMember } from '../types';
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

export const TenantsPage: React.FC = () => {
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({ name: '', slug: '' });

  const [selectedTenant, setSelectedTenant] = useState<Tenant | null>(null);
  const [members, setMembers] = useState<TenantMember[]>([]);
  const [memberEmail, setMemberEmail] = useState('');
  const [memberRole, setMemberRole] = useState('SECURITY_ANALYST');

  const load = useCallback(async () => {
    setError(null);
    try {
      const { data } = await api.get<Tenant[]>('/tenants');
      setTenants(data);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const createTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/tenants', form);
      setCreateOpen(false);
      setForm({ name: '', slug: '' });
      setNotice('Tenant created successfully.');
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const openMembers = async (t: Tenant) => {
    setSelectedTenant(t);
    try {
      const { data } = await api.get<TenantMember[]>(`/tenants/${t.id}/members`);
      setMembers(data);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const addMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTenant) return;
    try {
      await api.post(`/tenants/${selectedTenant.id}/members`, { email: memberEmail, role: memberRole });
      setMemberEmail('');
      const { data } = await api.get<TenantMember[]>(`/tenants/${selectedTenant.id}/members`);
      setMembers(data);
      setNotice('Tenant member role updated.');
      await load();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  return (
    <div>
      <PageHeader
        title="Tenant Management"
        description="Strictly isolated multi-tenant organizations with scoped RBAC role assignments."
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <Plus className="w-4 h-4" /> Create Tenant
          </Button>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      {loading ? (
        <LoadingState />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {tenants.map((t) => (
            <Card key={t.id} className="p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div className="w-9 h-9 rounded-md bg-slate-100 border border-slate-200 flex items-center justify-center text-slate-700">
                    <Building2 className="w-4 h-4" />
                  </div>
                  <Badge variant={decisionVariant(t.status)}>{t.status}</Badge>
                </div>
                <h3 className="text-sm font-semibold text-slate-900 mt-3">{t.name}</h3>
                <code className="text-[11px] font-mono text-slate-500">{t.slug}</code>
              </div>
              <div className="flex items-center justify-between pt-3 border-t border-slate-100 text-xs">
                <span className="text-slate-600">{t.memberCount} members · {formatRelativeTime(t.createdAt)}</span>
                <Button variant="secondary" size="sm" onClick={() => void openMembers(t)}>
                  <Users className="w-3.5 h-3.5" /> Members
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="Create Tenant">
        <form onSubmit={createTenant} className="space-y-4">
          <Field label="Organization Name">
            <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className={inputCls} />
          </Field>
          <Field label="Slug" hint="Lowercase alphanumeric and hyphens only.">
            <input required value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value })} className={`${inputCls} font-mono`} placeholder="wayne-enterprises" />
          </Field>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button type="submit">Create Tenant</Button>
          </div>
        </form>
      </Modal>

      <Modal open={!!selectedTenant} onClose={() => setSelectedTenant(null)} title={`Members — ${selectedTenant?.name || ''}`} maxWidth="max-w-xl">
        <form onSubmit={addMember} className="flex flex-col sm:flex-row gap-2 pb-4 mb-4 border-b border-slate-200">
          <input required type="email" value={memberEmail} onChange={(e) => setMemberEmail(e.target.value)} placeholder="user@company.com" className={`${inputCls} flex-1`} />
          <select value={memberRole} onChange={(e) => setMemberRole(e.target.value)} className={`${inputCls} sm:w-44`}>
            {['PLATFORM_ADMIN', 'TENANT_ADMIN', 'SECURITY_ANALYST', 'API_DEVELOPER', 'VIEWER'].map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
          <Button type="submit" size="sm">Assign</Button>
        </form>
        <div className="divide-y divide-slate-100">
          {members.map((m) => (
            <div key={m.id} className="py-2.5 flex items-center justify-between text-xs">
              <div>
                <div className="font-medium text-slate-900">{m.fullName}</div>
                <div className="text-slate-500">{m.email}</div>
              </div>
              <Badge variant="info" mono>{m.role}</Badge>
            </div>
          ))}
        </div>
      </Modal>
    </div>
  );
};
