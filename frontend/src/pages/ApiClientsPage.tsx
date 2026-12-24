import React, { useCallback, useEffect, useState } from 'react';
import { Copy, KeyRound, Plus, ShieldOff, Check } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { ApiClient, ApiKeyMetadata, GeneratedApiKeyResponse, Tenant } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  decisionVariant,
  EmptyState,
  Field,
  formatRelativeTime,
  inputCls,
  LoadingState,
  Modal,
  PageHeader,
} from '../components/ui';

export const ApiClientsPage: React.FC = () => {
  const [clients, setClients] = useState<ApiClient[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({ tenantId: '', clientName: '', clientIdentifier: '', description: '' });
  const [saving, setSaving] = useState(false);

  const [selectedClient, setSelectedClient] = useState<ApiClient | null>(null);
  const [keys, setKeys] = useState<ApiKeyMetadata[]>([]);
  const [keysLoading, setKeysLoading] = useState(false);
  const [keyLabel, setKeyLabel] = useState('production-key');
  const [keyExpiryDays, setKeyExpiryDays] = useState('90');
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadData = useCallback(async () => {
    setError(null);
    try {
      const [cRes, tRes] = await Promise.all([
        api.get<ApiClient[]>('/clients'),
        api.get<Tenant[]>('/tenants'),
      ]);
      setClients(cRes.data);
      setTenants(tRes.data);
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
    void loadData();
  }, [loadData]);

  const openKeys = async (client: ApiClient) => {
    setSelectedClient(client);
    setRevealedKey(null);
    setKeysLoading(true);
    try {
      const { data } = await api.get<ApiKeyMetadata[]>(`/clients/${client.id}/keys`);
      setKeys(data);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setKeysLoading(false);
    }
  };

  const createClient = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await api.post('/clients', form);
      setCreateOpen(false);
      setForm({ tenantId: tenants[0]?.id || '', clientName: '', clientIdentifier: '', description: '' });
      setNotice('API client registered successfully.');
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const toggleStatus = async (client: ApiClient) => {
    const next = client.status === 'ACTIVE' ? 'INACTIVE' : 'ACTIVE';
    try {
      await api.put(`/clients/${client.id}`, {
        clientName: client.clientName,
        description: client.description || '',
        status: next,
      });
      setNotice(`Client '${client.clientName}' marked ${next}.`);
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const generateKey = async () => {
    if (!selectedClient) return;
    setError(null);
    try {
      const { data } = await api.post<GeneratedApiKeyResponse>(`/clients/${selectedClient.id}/keys`, {
        label: keyLabel.trim() || 'default-key',
        expiresInDays: keyExpiryDays ? Number(keyExpiryDays) : null,
      });
      setRevealedKey(data.plainApiKey);
      setCopied(false);
      const listRes = await api.get<ApiKeyMetadata[]>(`/clients/${selectedClient.id}/keys`);
      setKeys(listRes.data);
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const revokeKey = async (keyId: string) => {
    if (!selectedClient) return;
    try {
      await api.post(`/clients/${selectedClient.id}/keys/${keyId}/revoke`);
      const listRes = await api.get<ApiKeyMetadata[]>(`/clients/${selectedClient.id}/keys`);
      setKeys(listRes.data);
      setNotice('API key revoked immediately and synced to gateway.');
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const copyKey = async () => {
    if (!revealedKey) return;
    await navigator.clipboard.writeText(revealedKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div>
      <PageHeader
        title="API Clients & Keys"
        description="Register consuming applications, issue high-entropy API keys (displayed once), and revoke compromised credentials instantly."
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <Plus className="w-4 h-4" />
            Register Client
          </Button>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      {loading ? (
        <LoadingState />
      ) : clients.length === 0 ? (
        <Card>
          <EmptyState
            icon={<KeyRound className="w-5 h-5" />}
            title="No API clients registered"
            description="Register your first API client to issue credentials for protected gateway routes."
            action={<Button onClick={() => setCreateOpen(true)}>Register Client</Button>}
          />
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Client</th>
                  <th className="py-2.5 px-4 font-medium">Tenant</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Active Keys</th>
                  <th className="py-2.5 px-4 font-medium">Created</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {clients.map((client) => (
                  <tr key={client.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900">{client.clientName}</div>
                      <div className="font-mono text-[11px] text-slate-500">{client.clientIdentifier}</div>
                    </td>
                    <td className="py-3 px-4 text-slate-600">{client.tenantName}</td>
                    <td className="py-3 px-4">
                      <Badge variant={decisionVariant(client.status)}>{client.status}</Badge>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-800">{client.activeKeys}</td>
                    <td className="py-3 px-4 text-slate-500">{formatRelativeTime(client.createdAt)}</td>
                    <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                      <Button variant="secondary" size="sm" onClick={() => void openKeys(client)}>
                        <KeyRound className="w-3.5 h-3.5" />
                        Manage Keys
                      </Button>
                      <Button variant="ghost" size="sm" onClick={() => void toggleStatus(client)}>
                        {client.status === 'ACTIVE' ? 'Deactivate' : 'Activate'}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Register Client Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Register API Client"
        subtitle="Create a tenant-scoped identity for issuing API keys."
      >
        <form onSubmit={createClient} className="space-y-4">
          <Field label="Tenant">
            <select
              required
              value={form.tenantId}
              onChange={(e) => setForm({ ...form, tenantId: e.target.value })}
              className={inputCls}
            >
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>{t.name} ({t.slug})</option>
              ))}
            </select>
          </Field>
          <Field label="Client Name">
            <input
              required
              value={form.clientName}
              onChange={(e) => setForm({ ...form, clientName: e.target.value })}
              placeholder="Billing Microservice"
              className={inputCls}
            />
          </Field>
          <Field label="Client Identifier" hint="Unique alphanumeric slug (letters, digits, dot, dash, underscore).">
            <input
              required
              value={form.clientIdentifier}
              onChange={(e) => setForm({ ...form, clientIdentifier: e.target.value })}
              placeholder="acme-billing-svc"
              className={`${inputCls} font-mono`}
            />
          </Field>
          <Field label="Description">
            <textarea
              rows={2}
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              className={inputCls}
            />
          </Field>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button type="submit" loading={saving}>Register Client</Button>
          </div>
        </form>
      </Modal>

      {/* Manage Keys Modal */}
      <Modal
        open={!!selectedClient}
        onClose={() => { setSelectedClient(null); setRevealedKey(null); }}
        title={`API Keys — ${selectedClient?.clientName || ''}`}
        subtitle="Keys are stored only as SHA-256 hashes. Plaintext values are displayed strictly once on creation."
        maxWidth="max-w-2xl"
      >
        {revealedKey && (
          <div className="mb-5 p-4 rounded-md bg-amber-50 border border-amber-300 space-y-2">
            <div className="text-xs font-semibold text-amber-900">
              Save this API key now — it will never be shown again!
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 px-2.5 py-1.5 text-xs bg-white border border-amber-200 rounded font-mono break-all text-slate-900">
                {revealedKey}
              </code>
              <Button variant="secondary" size="sm" onClick={() => void copyKey()}>
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-5 pb-5 border-b border-slate-200">
          <Field label="Key Label">
            <input value={keyLabel} onChange={(e) => setKeyLabel(e.target.value)} className={inputCls} />
          </Field>
          <Field label="Expires in (days)">
            <input type="number" min="1" value={keyExpiryDays} onChange={(e) => setKeyExpiryDays(e.target.value)} className={inputCls} />
          </Field>
          <div className="flex items-end">
            <Button onClick={() => void generateKey()} className="w-full">
              <Plus className="w-3.5 h-3.5" /> Generate Key
            </Button>
          </div>
        </div>

        {keysLoading ? (
          <LoadingState label="Loading key metadata..." />
        ) : keys.length === 0 ? (
          <p className="text-xs text-slate-500 text-center py-6">No keys generated for this client yet.</p>
        ) : (
          <div className="divide-y divide-slate-100 border border-slate-200 rounded-md overflow-hidden">
            {keys.map((k) => (
              <div key={k.id} className="flex items-center justify-between px-3.5 py-2.5 text-xs bg-white">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <code className="font-mono font-semibold text-slate-900">{k.keyPrefix}••••••</code>
                    <Badge variant={decisionVariant(k.status)}>{k.status}</Badge>
                    {k.label && <span className="text-slate-500">{k.label}</span>}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Created {formatRelativeTime(k.createdAt)}
                    {k.expiresAt ? ` · Expires ${new Date(k.expiresAt).toLocaleDateString()}` : ' · No expiration'}
                  </div>
                </div>
                {k.status === 'ACTIVE' && (
                  <Button variant="danger" size="sm" onClick={() => void revokeKey(k.id)}>
                    <ShieldOff className="w-3.5 h-3.5" /> Revoke
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </Modal>
    </div>
  );
};
