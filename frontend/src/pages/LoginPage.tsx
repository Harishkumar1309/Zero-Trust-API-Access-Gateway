import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Lock, Shield, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getErrorMessage } from '../lib/api';
import { AlertBanner, Button, Field, inputCls } from '../components/ui';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!email.trim() || !password) {
      setError('Please enter both email address and password.');
      return;
    }
    setSubmitting(true);
    try {
      await login(email.trim(), password);
      navigate('/', { replace: true });
    } catch (err) {
      setError(getErrorMessage(err, 'Invalid credentials. Please verify and try again.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex bg-[#F6F7F9]">
      {/* Left security brand panel */}
      <div className="hidden lg:flex lg:w-[44%] bg-[#0B1220] text-white p-12 flex-col justify-between border-r border-[#1E2A40]">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-md bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-sky-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="text-lg font-semibold tracking-tight leading-none">ZeroGate</div>
            <div className="text-[11px] font-mono text-[#7C8CA5] mt-1 tracking-wider">ZERO-TRUST API ACCESS GATEWAY</div>
          </div>
        </div>

        <div className="space-y-6 max-w-md">
          <h1 className="text-3xl font-semibold tracking-tight leading-tight text-white">
            Verify every request. Trust nothing by default.
          </h1>
          <p className="text-sm text-[#94A3B8] leading-relaxed">
            Centralized identity verification, dynamic RBAC/ABAC policy enforcement, distributed Redis token-bucket
            rate limiting, SSRF-safe routing, and real-time threat telemetry across every protected API.
          </p>
          <div className="space-y-3 pt-2 border-t border-[#1E2A40]">
            {[
              'RS256 asymmetric JWT & hashed API key verification',
              'Deterministic policy evaluation with instant Redis sync',
              'Tenant-isolated audit trail & explainable access decisions',
            ].map((item) => (
              <div key={item} className="flex items-center gap-2.5 text-xs text-[#CBD5E1]">
                <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
                <span>{item}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="text-[11px] font-mono text-[#64748B]">
          SPRING CLOUD GATEWAY · JAVA 21 · POSTGRESQL 16 · REDIS
        </div>
      </div>

      {/* Right login form */}
      <div className="flex-1 flex items-center justify-center p-6">
        <div className="w-full max-w-sm">
          <div className="lg:hidden flex items-center gap-2.5 mb-8">
            <div className="w-8 h-8 rounded-md bg-[#0B1220] flex items-center justify-center text-sky-400">
              <Shield className="w-4 h-4" />
            </div>
            <span className="text-lg font-semibold text-slate-900">ZeroGate</span>
          </div>

          <div className="bg-white border border-[#E4E7EC] rounded-lg shadow-[0_1px_3px_rgba(16,24,40,0.06)] p-7">
            <div className="flex items-center gap-2 text-slate-900 mb-1">
              <Lock className="w-4 h-4 text-blue-700" />
              <h2 className="text-lg font-semibold tracking-tight">Sign in to Console</h2>
            </div>
            <p className="text-xs text-slate-500 mb-6">
              Authenticate with your ZeroGate administrator account to manage policies and gateways.
            </p>

            {error && <AlertBanner type="error" message={error} onDismiss={() => setError(null)} />}

            <form onSubmit={handleSubmit} className="space-y-4">
              <Field label="Email address">
                <input
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@zerogate.local"
                  className={inputCls}
                />
              </Field>
              <Field label="Password">
                <input
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className={inputCls}
                />
              </Field>
              <Button type="submit" loading={submitting} className="w-full mt-2">
                Sign in securely
              </Button>
            </form>
          </div>
          <p className="text-center text-[11px] text-slate-500 mt-4">
            Protected by RS256 signed sessions &amp; refresh-token replay detection.
          </p>
        </div>
      </div>
    </div>
  );
};
