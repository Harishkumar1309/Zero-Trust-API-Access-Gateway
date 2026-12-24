import React, { useEffect, useState } from 'react';
import { CheckCircle2, FlaskConical, Play, XCircle } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import type { SimulationResult, Tenant } from '../types';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  decisionVariant,
  Field,
  inputCls,
  PageHeader,
} from '../components/ui';

export const PolicySimulatorPage: React.FC = () => {
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [tenantId, setTenantId] = useState('');
  const [clientIdentifier, setClientIdentifier] = useState('acme-web-portal');
  const [httpMethod, setHttpMethod] = useState('GET');
  const [path, setPath] = useState('/gateway/users/api/v1/users');
  const [rolesCsv, setRolesCsv] = useState('TENANT_ADMIN');
  const [trustedDevice, setTrustedDevice] = useState(true);
  const [attrText, setAttrText] = useState('{"region": "us-east"}');

  const [result, setResult] = useState<SimulationResult | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.get<Tenant[]>('/tenants').then(({ data }) => {
      setTenants(data);
      if (data.length > 0) setTenantId(data[0].id);
    }).catch((err) => setError(getErrorMessage(err)));
  }, []);

  const runSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    let attributes: Record<string, string> = {};
    if (attrText.trim()) {
      try {
        attributes = JSON.parse(attrText) as Record<string, string>;
      } catch {
        setError('Request attributes must be valid JSON.');
        return;
      }
    }
    setRunning(true);
    try {
      const { data } = await api.post<SimulationResult>('/policies/simulate', {
        tenantId,
        clientIdentifier: clientIdentifier.trim() || null,
        httpMethod,
        path: path.trim(),
        roles: rolesCsv.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
        trustedDevice,
        attributes,
      });
      setResult(data);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Policy Simulator"
        description="Test access decisions side-effect-free against active tenant policies. No requests are forwarded and no state is mutated."
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 lg:grid-cols-5 gap-5">
        <Card className="lg:col-span-2 p-5">
          <h2 className="text-sm font-semibold text-slate-900 mb-4">Request Context</h2>
          <form onSubmit={runSimulation} className="space-y-4">
            <Field label="Tenant">
              <select required value={tenantId} onChange={(e) => setTenantId(e.target.value)} className={inputCls}>
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>{t.name} ({t.slug})</option>
                ))}
              </select>
            </Field>
            <div className="grid grid-cols-3 gap-2">
              <Field label="Method">
                <select value={httpMethod} onChange={(e) => setHttpMethod(e.target.value)} className={`${inputCls} font-mono`}>
                  {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </Field>
              <div className="col-span-2">
                <Field label="API Client ID">
                  <input value={clientIdentifier} onChange={(e) => setClientIdentifier(e.target.value)} className={`${inputCls} font-mono`} />
                </Field>
              </div>
            </div>
            <Field label="Request Path">
              <input required value={path} onChange={(e) => setPath(e.target.value)} className={`${inputCls} font-mono`} placeholder="/gateway/users/api/v1/users" />
            </Field>
            <Field label="User Roles (comma-separated)">
              <input value={rolesCsv} onChange={(e) => setRolesCsv(e.target.value)} className={`${inputCls} font-mono`} />
            </Field>
            <Field label="Request Attributes (JSON)">
              <textarea rows={3} value={attrText} onChange={(e) => setAttrText(e.target.value)} className={`${inputCls} font-mono text-xs`} />
            </Field>
            <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input type="checkbox" checked={trustedDevice} onChange={(e) => setTrustedDevice(e.target.checked)} />
              Simulated verified trusted device context
            </label>
            <Button type="submit" loading={running} className="w-full">
              <Play className="w-3.5 h-3.5" />
              Evaluate Decision
            </Button>
          </form>
        </Card>

        <Card className="lg:col-span-3 p-5">
          <h2 className="text-sm font-semibold text-slate-900 mb-4">Explainable Evaluation Trace</h2>
          {!result ? (
            <div className="flex flex-col items-center justify-center py-16 text-center text-slate-500">
              <FlaskConical className="w-8 h-8 text-slate-300 mb-2" />
              <p className="text-sm font-medium text-slate-700">Ready to simulate</p>
              <p className="text-xs max-w-sm mt-1">
                Submit a request context on the left to inspect policy precedence, matched rule, and step-by-step reasons.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              <div className={`p-4 rounded-md border ${
                result.decision === 'ALLOW'
                  ? 'bg-emerald-50 border-emerald-200'
                  : 'bg-red-50 border-red-200'
              }`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Badge variant={decisionVariant(result.decision)} mono>{result.decision}</Badge>
                    {result.matchedPolicyName && (
                      <span className="text-xs font-semibold text-slate-900">
                        Matched: {result.matchedPolicyName} (v{result.matchedPolicyVersion})
                      </span>
                    )}
                  </div>
                  {result.rateLimit && (
                    <span className="font-mono text-[11px] text-slate-700">
                      Limit: {result.rateLimit.requests} / {result.rateLimit.windowSeconds}s
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-700 mt-2">{result.reason}</p>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-2.5">
                  Policy Evaluation Waterfall ({result.steps.length} evaluated)
                </h3>
                <div className="space-y-2">
                  {result.steps.map((step, idx) => (
                    <div
                      key={`${step.policyId}-${idx}`}
                      className={`flex items-start gap-3 p-3 rounded-md border text-xs ${
                        step.matched ? 'border-blue-300 bg-blue-50/40' : 'border-slate-200 bg-white'
                      }`}
                    >
                      {step.matched ? (
                        <CheckCircle2 className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="w-4 h-4 text-slate-300 shrink-0 mt-0.5" />
                      )}
                      <div className="flex-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] text-slate-500">#{idx + 1} · P{step.priority}</span>
                          <span className="font-semibold text-slate-900">{step.policyName}</span>
                          <Badge variant={decisionVariant(step.effect)} mono>{step.effect}</Badge>
                        </div>
                        <p className="text-slate-600 mt-1">{step.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};
