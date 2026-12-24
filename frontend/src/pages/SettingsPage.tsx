import React, { useEffect, useState } from 'react';
import { RefreshCw, Server, Shield } from 'lucide-react';
import { api, getErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { SystemHealth } from '../types';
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

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [saving, setSaving] = useState(false);

  const loadHealth = async () => {
    try {
      const { data } = await api.get<SystemHealth>('/system/health');
      setHealth(data);
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  useEffect(() => {
    void loadHealth();
  }, []);

  const syncSnapshot = async () => {
    try {
      await api.post('/system/sync-snapshot');
      setNotice('Control-plane snapshot re-published to Redis and gateway nodes.');
      await loadHealth();
    } catch (err) {
      setError(getErrorMessage(err));
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await api.post('/auth/change-password', { currentPassword, newPassword });
      setCurrentPassword('');
      setNewPassword('');
      setNotice('Password updated and previous refresh tokens revoked.');
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Settings & System Health"
        description="Account security, password rotation, gateway snapshot control, and infrastructure diagnostics."
        actions={
          <Button variant="secondary" size="sm" onClick={() => void syncSnapshot()}>
            <RefreshCw className="w-3.5 h-3.5" /> Force Gateway Sync
          </Button>
        }
      />

      {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}
      {notice && <AlertBanner type="success" message={notice} onDismiss={() => setNotice(null)} />}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card className="p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-blue-700" />
            <h2 className="text-sm font-semibold text-slate-900">Administrator Profile</h2>
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs bg-slate-50 border border-slate-200 rounded-md p-3.5">
            <div><span className="text-slate-500 block">Full Name</span><span className="font-medium text-slate-900">{user?.fullName}</span></div>
            <div><span className="text-slate-500 block">Email</span><span className="font-mono text-slate-900">{user?.email}</span></div>
            <div className="col-span-2">
              <span className="text-slate-500 block mb-1">Assigned Roles</span>
              <div className="flex flex-wrap gap-1.5">
                {user?.roles.map((r) => <Badge key={r} variant="info" mono>{r}</Badge>)}
              </div>
            </div>
          </div>

          <form onSubmit={changePassword} className="space-y-3 pt-2 border-t border-slate-200">
            <h3 className="text-xs font-semibold text-slate-900 uppercase tracking-wide">Change Password</h3>
            <Field label="Current Password">
              <input type="password" required value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} className={inputCls} />
            </Field>
            <Field label="New Password" hint="Minimum 10 characters. Revokes all active refresh sessions.">
              <input type="password" required minLength={10} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className={inputCls} />
            </Field>
            <Button type="submit" loading={saving}>Update Password</Button>
          </form>
        </Card>

        <Card className="p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-emerald-700" />
              <h2 className="text-sm font-semibold text-slate-900">System Health</h2>
            </div>
            {health && <Badge variant={decisionVariant(health.status)} mono>{health.status}</Badge>}
          </div>

          {health ? (
            <div className="divide-y divide-slate-100 text-xs border border-slate-200 rounded-md overflow-hidden">
              {[
                { label: 'PostgreSQL 16', value: health.database, badge: true },
                { label: 'Redis Distributed Cache', value: health.redis, badge: true },
                { label: 'Gateway Snapshot Synced', value: health.gatewaySnapshotSynced ? 'UP' : 'DOWN', badge: true },
                { label: 'Java Runtime', value: health.javaVersion },
                { label: 'Uptime', value: `${health.uptimeSeconds}s` },
                { label: 'JVM Heap Used / Max', value: `${health.memory.usedMb} MB / ${health.memory.maxMb} MB` },
              ].map((row) => (
                <div key={row.label} className="flex items-center justify-between px-4 py-2.5 bg-white">
                  <span className="text-slate-600">{row.label}</span>
                  {row.badge ? (
                    <Badge variant={decisionVariant(row.value)} mono>{row.value}</Badge>
                  ) : (
                    <span className="font-mono text-slate-900">{row.value}</span>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">Checking component status...</p>
          )}
        </Card>
      </div>
    </div>
  );
};
