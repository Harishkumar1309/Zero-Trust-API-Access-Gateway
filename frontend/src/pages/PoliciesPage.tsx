import React, { useCallback, useEffect, useState } from 'react';
import { History, Plus, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { Policy, PolicyDocument, PolicyVersion, Tenant } from '../types';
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
  MethodPill,
  Modal,
  PageHeader,
} from '../components/ui';

const DEFAULT_RULES: PolicyDocument = {
  conditions: {
    resource: '/gateway/users/**',
    methods: ['GET'],
    roles: [],
    clientIdentifiers: [],
    requireTrustedDevice: false,
    timeWindow: null,
    attributes: {},
  },
  rateLimit: { requests: 60, windowSeconds: 60, burstCapacity: 80 },
};

export const PoliciesPage: React.FC = () => {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<Policy | null>(null);
  const [mode, setMode] = useState<'visual' | 'json'>('visual');
  const [saving, setSaving] = useState(false);

  const [tenantId, setTenantId] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState(100);
  const [effect, setEffect] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [enabled, setEnabled] = useState(true);
  const [resource, setResource] = useState('/gateway/users/**');
  const [methodsCsv, setMethodsCsv] = useState('GET, POST');
  const [rolesCsv, setRolesCsv] = useState('');
  const [clientsCsv, setClientsCsv] = useState('');
  const [requireTrusted, setRequireTrusted] = useState(false);
  const [rlRequests, setRlRequests] = useState('60');
  const [rlWindow, setRlWindow] = useState('60');
  const [jsonText, setJsonText] = useState(JSON.stringify(DEFAULT_RULES, null, 2));

  const [historyPolicy, setHistoryPolicy] = useState<Policy | null>(null);
  const [versions, setVersions] = useState<PolicyVersion[]>([]);

  const loadData = useCallback(async () => {
    setError(null);
    try {
      const [pRes, tRes] = await Promise.all([
        api.get<Policy[]>('/policies'),
        api.get<Tenant[]>('/tenants'),
      ]);
      setPolicies(pRes.data);
      setTenants(tRes.data);
      if (tRes.data.length > 0 && !tenantId) setTenantId(tRes.data[0].id);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [tenantId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const buildRulesFromVisual = (): PolicyDocument => ({
    conditions: {
      resource: resource.trim() || '/**',
      methods: methodsCsv.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
      roles: rolesCsv.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
      clientIdentifiers: clientsCsv.split(',').map((s) => s.trim()).filter(Boolean),
      requireTrustedDevice: requireTrusted,
      timeWindow: null,
      attributes: {},
    },
    rateLimit: rlRequests && rlWindow
      ? { requests: Number(rlRequests), windowSeconds: Number(rlWindow), burstCapacity: Number(rlRequests) }
      : null,
  });

  const openCreate = () => {
    setEditing(null);
    setMode('visual');
    setName('');
    setDescription('');
    setPriority(100);
    setEffect('ALLOW');
    setEnabled(true);
    setResource('/gateway/users/**');
    setMethodsCsv('GET');
    setRolesCsv('');
    setClientsCsv('');
    setRequireTrusted(false);
    setRlRequests('60');
    setRlWindow('60');
    setJsonText(JSON.stringify(DEFAULT_RULES, null, 2));
    setEditorOpen(true);
  };

  const openEdit = (p: Policy) => {
    setEditing(p);
    setMode('visual');
    setTenantId(p.tenantId);
    setName(p.name);
    setDescription(p.description || '');
    setPriority(p.priority);
    setEffect(p.effect);
    setEnabled(p.enabled);
    setResource(p.rules.conditions?.resource || '/**');
    setMethodsCsv((p.rules.conditions?.methods || []).join(', '));
    setRolesCsv((p.rules.conditions?.roles || []).join(', '));
    setClientsCsv((p.rules.conditions?.clientIdentifiers || []).join(', '));
    setRequireTrusted(Boolean(p.rules.conditions?.requireTrustedDevice));
    setRlRequests(p.rules.rateLimit?.requests ? String(p.rules.rateLimit.requests) : '');
    setRlWindow(p.rules.rateLimit?.windowSeconds ? String(p.rules.rateLimit.windowSeconds) : '');
    setJsonText(JSON.stringify(p.rules, null, 2));
    setEditorOpen(true);
  };

  const switchMode = (next: 'visual' | 'json') => {
    if (next === 'json') {
      setJsonText(JSON.stringify(buildRulesFromVisual(), null, 2));
    } else {
      try {
        const parsed = JSON.parse(jsonText) as PolicyDocument;
        setResource(parsed.conditions?.resource || '/**');
        setMethodsCsv((parsed.conditions?.methods || []).join(', '));
        setRolesCsv((parsed.conditions?.roles || []).join(', '));
        setClientsCsv((parsed.conditions?.clientIdentifiers || []).join(', '));
        setRequireTrusted(Boolean(parsed.conditions?.requireTrustedDevice));
        setRlRequests(parsed.rateLimit?.requests ? String(parsed.rateLimit.requests) : '');
        setRlWindow(parsed.rateLimit?.windowSeconds ? String(parsed.rateLimit.windowSeconds) : '');
      } catch {
        setError('Fix invalid JSON before switching to visual builder.');
        return;
      }
    }
    setMode(next);
  };

  const savePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    let rules: PolicyDocument;
    try {
      rules = mode === 'json' ? (JSON.parse(jsonText) as PolicyDocument) : buildRulesFromVisual();
    } catch {
      setError('Policy rules JSON is invalid.');
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.put(`/policies/${editing.id}`, { name, description, priority, effect, rules, enabled });
        setNotice(`Policy '${name}' updated and pushed live to gateway.`);
      } else {
        await api.post('/policies', { tenantId, name, description, priority, effect, rules, enabled });
        setNotice(`Policy '${name}' created and activated without restart.`);
      }
      setEditorOpen(false);
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const toggleEnabled = async (p: Policy) => {
    try {
      await api.put(`/policies/${p.id}`, {
        name: p.name, description: p.description || '', priority: p.priority,
        effect: p.effect, rules: p.rules, enabled: !p.enabled,
      });
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const deletePolicy = async (p: Policy) => {
    if (!confirm(`Delete policy '${p.name}'?`)) return;
    try {
      await api.delete(`/policies/${p.id}`);
      setNotice(`Policy '${p.name}' deleted.`);
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const openHistory = async (p: Policy) => {
    setHistoryPolicy(p);
    try {
      const { data } = await api.get<PolicyVersion[]>(`/policies/${p.id}/versions`);
      setVersions(data);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const rollback = async (version: number) => {
    if (!historyPolicy) return;
    try {
      await api.post(`/policies/${historyPolicy.id}/rollback`, { targetVersion: version });
      setNotice(`Rolled back '${historyPolicy.name}' to v${version}.`);
      setHistoryPolicy(null);
      await loadData();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  return (
    <div>
      <PageHeader
        title="Policy Engine"
        description="Deterministic RBAC + ABAC access rules evaluated in priority order with explicit DENY precedence and live Redis propagation."
        actions={
          <Button onClick={openCreate}>
            <Plus className="w-4 h-4" />
            Create Policy
          </Button>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      {loading ? (
        <LoadingState />
      ) : policies.length === 0 ? (
        <Card>
          <EmptyState
            icon={<ShieldCheck className="w-5 h-5" />}
            title="No access policies configured"
            description="ZeroGate uses Default DENY. Create an ALLOW policy to permit authorized gateway traffic."
            action={<Button onClick={openCreate}>Create Policy</Button>}
          />
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 border-b border-[#E4E7EC]">
                <tr className="text-left text-[11px] uppercase tracking-wide text-slate-500">
                  <th className="py-2.5 px-4 font-medium">Priority</th>
                  <th className="py-2.5 px-4 font-medium">Policy</th>
                  <th className="py-2.5 px-4 font-medium">Effect</th>
                  <th className="py-2.5 px-4 font-medium">Resource &amp; Methods</th>
                  <th className="py-2.5 px-4 font-medium">Version</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {policies.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4 font-mono font-semibold tabular-nums text-slate-800">{p.priority}</td>
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900">{p.name}</div>
                      <div className="text-[11px] text-slate-500">{p.tenantName}</div>
                    </td>
                    <td className="py-3 px-4">
                      <Badge variant={decisionVariant(p.effect)} mono>{p.effect}</Badge>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-slate-800">{p.rules.conditions?.resource || '/**'}</div>
                      <div className="flex flex-wrap gap-1 mt-1">
                        {(p.rules.conditions?.methods?.length ? p.rules.conditions.methods : ['*']).map((m) => (
                          <MethodPill key={m} method={m} />
                        ))}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600">v{p.version}</td>
                    <td className="py-3 px-4">
                      <button
                        onClick={() => void toggleEnabled(p)}
                        className="cursor-pointer"
                        title="Toggle enabled"
                      >
                        <Badge variant={p.enabled ? 'allow' : 'neutral'}>
                          {p.enabled ? 'Enabled' : 'Disabled'}
                        </Badge>
                      </button>
                    </td>
                    <td className="py-3 px-4 text-right space-x-1 whitespace-nowrap">
                      <Button variant="ghost" size="sm" onClick={() => void openHistory(p)} title="Version history">
                        <History className="w-3.5 h-3.5" />
                      </Button>
                      <Button variant="secondary" size="sm" onClick={() => openEdit(p)}>Edit</Button>
                      <Button variant="ghost" size="sm" onClick={() => void deletePolicy(p)} title="Delete policy">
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

      {/* Policy Builder Modal */}
      <Modal
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        title={editing ? `Edit Policy — ${editing.name}` : 'Create Access Policy'}
        subtitle="Changes increment the policy version and propagate atomically to all gateway nodes."
        maxWidth="max-w-2xl"
      >
        <form onSubmit={savePolicy} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {!editing && (
              <Field label="Tenant">
                <select value={tenantId} onChange={(e) => setTenantId(e.target.value)} className={inputCls}>
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
              </Field>
            )}
            <Field label="Policy Name">
              <input required value={name} onChange={(e) => setName(e.target.value)} className={inputCls} placeholder="Admin API Protection" />
            </Field>
            <Field label="Priority (higher runs first)">
              <input type="number" min={1} max={10000} value={priority} onChange={(e) => setPriority(Number(e.target.value))} className={`${inputCls} font-mono`} />
            </Field>
            <Field label="Effect">
              <select value={effect} onChange={(e) => setEffect(e.target.value as 'ALLOW' | 'DENY')} className={inputCls}>
                <option value="ALLOW">ALLOW</option>
                <option value="DENY">DENY (overrides lower ALLOW)</option>
              </select>
            </Field>
          </div>
          <Field label="Description">
            <input value={description} onChange={(e) => setDescription(e.target.value)} className={inputCls} />
          </Field>

          <div className="flex items-center justify-between pt-2 border-t border-slate-200">
            <div className="flex gap-1 bg-slate-100 p-0.5 rounded-md">
              <button type="button" onClick={() => switchMode('visual')}
                className={`px-3 py-1 text-xs font-medium rounded cursor-pointer ${mode === 'visual' ? 'bg-white shadow text-slate-900' : 'text-slate-600'}`}>
                Visual Builder
              </button>
              <button type="button" onClick={() => switchMode('json')}
                className={`px-3 py-1 text-xs font-medium rounded cursor-pointer ${mode === 'json' ? 'bg-white shadow text-slate-900' : 'text-slate-600'}`}>
                JSON Editor
              </button>
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              Policy Enabled
            </label>
          </div>

          {mode === 'visual' ? (
            <div className="space-y-3 bg-slate-50 border border-slate-200 rounded-md p-4">
              <Field label="Resource Path Pattern (Ant syntax)" hint="e.g. /gateway/users/** or /gateway/orders/api/v1/*">
                <input required value={resource} onChange={(e) => setResource(e.target.value)} className={`${inputCls} font-mono`} />
              </Field>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="HTTP Methods (comma-separated)">
                  <input value={methodsCsv} onChange={(e) => setMethodsCsv(e.target.value)} className={`${inputCls} font-mono`} placeholder="GET, POST" />
                </Field>
                <Field label="Required Roles (optional)">
                  <input value={rolesCsv} onChange={(e) => setRolesCsv(e.target.value)} className={`${inputCls} font-mono`} placeholder="TENANT_ADMIN, API_CLIENT" />
                </Field>
                <Field label="Allowed Client IDs (optional)">
                  <input value={clientsCsv} onChange={(e) => setClientsCsv(e.target.value)} className={`${inputCls} font-mono`} placeholder="acme-web-portal" />
                </Field>
                <div className="grid grid-cols-2 gap-2">
                  <Field label="Rate Req">
                    <input type="number" min={1} value={rlRequests} onChange={(e) => setRlRequests(e.target.value)} className={`${inputCls} font-mono`} />
                  </Field>
                  <Field label="Window (s)">
                    <input type="number" min={1} value={rlWindow} onChange={(e) => setRlWindow(e.target.value)} className={`${inputCls} font-mono`} />
                  </Field>
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-1">
                <input type="checkbox" checked={requireTrusted} onChange={(e) => setRequireTrusted(e.target.checked)} />
                Require verified trusted device context (ABAC)
              </label>
            </div>
          ) : (
            <textarea
              rows={12}
              value={jsonText}
              onChange={(e) => setJsonText(e.target.value)}
              className={`${inputCls} font-mono text-xs leading-relaxed`}
            />
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setEditorOpen(false)}>Cancel</Button>
            <Button type="submit" loading={saving}>{editing ? 'Save New Version' : 'Create Policy'}</Button>
          </div>
        </form>
      </Modal>

      {/* Version History Modal */}
      <Modal
        open={!!historyPolicy}
        onClose={() => setHistoryPolicy(null)}
        title={`Version History — ${historyPolicy?.name || ''}`}
        subtitle="Immutable policy snapshots with one-click atomic rollback."
        maxWidth="max-w-xl"
      >
        <div className="divide-y divide-slate-100 border border-slate-200 rounded-md overflow-hidden">
          {versions.map((v) => (
            <div key={v.id} className="flex items-center justify-between px-4 py-3 text-xs bg-white">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono font-semibold text-slate-900">v{v.version}</span>
                  <Badge variant={decisionVariant(v.effect)} mono>{v.effect}</Badge>
                  <span className="text-slate-500">priority {v.priority}</span>
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  {v.rules.conditions?.resource} · {formatRelativeTime(v.createdAt)}
                </div>
              </div>
              {historyPolicy && v.version !== historyPolicy.version && (
                <Button variant="secondary" size="sm" onClick={() => void rollback(v.version)}>
                  <RotateCcw className="w-3 h-3" /> Rollback
                </Button>
              )}
            </div>
          ))}
        </div>
      </Modal>
    </div>
  );
};
