import React from 'react';
import { AlertTriangle, CheckCircle2, Info, Loader2, ShieldAlert, X } from 'lucide-react';

export const Badge: React.FC<{
  children: React.ReactNode;
  variant?: 'allow' | 'deny' | 'warn' | 'blocked' | 'neutral' | 'info';
  mono?: boolean;
}> = ({ children, variant = 'neutral', mono = false }) => {
  const styles: Record<string, string> = {
    allow: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    deny: 'bg-red-50 text-red-700 border-red-200',
    warn: 'bg-amber-50 text-amber-800 border-amber-200',
    blocked: 'bg-rose-50 text-rose-800 border-rose-200',
    info: 'bg-blue-50 text-blue-700 border-blue-200',
    neutral: 'bg-slate-100 text-slate-700 border-slate-200',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${styles[variant]} ${mono ? 'font-mono' : ''}`}
    >
      {children}
    </span>
  );
};

export function decisionVariant(decision?: string): 'allow' | 'deny' | 'warn' | 'blocked' | 'neutral' {
  switch ((decision || '').toUpperCase()) {
    case 'ALLOW':
    case 'ACTIVE':
    case 'UP':
    case 'RESOLVED':
      return 'allow';
    case 'DENY':
    case 'REVOKED':
    case 'CRITICAL':
    case 'DOWN':
      return 'deny';
    case 'RATE_LIMITED':
    case 'WARNING':
    case 'MEDIUM':
    case 'SUSPENDED':
    case 'DEGRADED':
      return 'warn';
    case 'BLOCKED':
    case 'HIGH':
    case 'OPEN':
      return 'blocked';
    default:
      return 'neutral';
  }
}

export const MethodPill: React.FC<{ method?: string }> = ({ method }) => {
  const m = (method || 'GET').toUpperCase();
  const styles: Record<string, string> = {
    GET: 'text-emerald-700 bg-emerald-50 border-emerald-200',
    POST: 'text-blue-700 bg-blue-50 border-blue-200',
    PUT: 'text-amber-700 bg-amber-50 border-amber-200',
    PATCH: 'text-purple-700 bg-purple-50 border-purple-200',
    DELETE: 'text-red-700 bg-red-50 border-red-200',
    '*': 'text-slate-700 bg-slate-100 border-slate-300',
  };
  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 text-[11px] font-mono font-semibold rounded border ${styles[m] || styles['*']}`}>
      {m}
    </span>
  );
};

export const PageHeader: React.FC<{
  title: string;
  description: string;
  actions?: React.ReactNode;
}> = ({ title, description, actions }) => (
  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-6">
    <div>
      <h1 className="text-xl font-semibold tracking-tight text-slate-900">{title}</h1>
      <p className="text-sm text-slate-500 mt-0.5">{description}</p>
    </div>
    {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
  </div>
);

export const Card: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <div className={`bg-white border border-[#E4E7EC] rounded-lg shadow-[0_1px_2px_rgba(16,24,40,0.04)] ${className}`}>
    {children}
  </div>
);

export const Button: React.FC<
  React.ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
    size?: 'sm' | 'md';
    loading?: boolean;
  }
> = ({ variant = 'primary', size = 'md', loading = false, className = '', children, disabled, ...props }) => {
  const variants = {
    primary: 'bg-[#1D4ED8] hover:bg-[#1E40AF] text-white border border-transparent',
    secondary: 'bg-white hover:bg-slate-50 text-slate-700 border border-[#D0D5DD]',
    danger: 'bg-red-600 hover:bg-red-700 text-white border border-transparent',
    ghost: 'bg-transparent hover:bg-slate-100 text-slate-600 border border-transparent',
  };
  const sizes = {
    sm: 'px-2.5 py-1.5 text-xs',
    md: 'px-3.5 py-2 text-sm',
  };
  return (
    <button
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center gap-1.5 font-medium rounded-md transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500/30 disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer ${variants[variant]} ${sizes[size]} ${className}`}
      {...props}
    >
      {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
      {children}
    </button>
  );
};

export const AlertBanner: React.FC<{
  type?: 'error' | 'success' | 'warning' | 'info';
  message: string;
  onDismiss?: () => void;
}> = ({ type = 'error', message, onDismiss }) => {
  const styles = {
    error: 'bg-red-50 border-red-200 text-red-800',
    success: 'bg-emerald-50 border-emerald-200 text-emerald-800',
    warning: 'bg-amber-50 border-amber-200 text-amber-800',
    info: 'bg-blue-50 border-blue-200 text-blue-800',
  };
  const Icon = type === 'error' ? ShieldAlert : type === 'success' ? CheckCircle2 : type === 'warning' ? AlertTriangle : Info;
  return (
    <div className={`flex items-start gap-2.5 px-3.5 py-2.5 rounded-md border text-sm mb-4 ${styles[type]}`} role="alert">
      <Icon className="w-4 h-4 mt-0.5 shrink-0" />
      <span className="flex-1">{message}</span>
      {onDismiss && (
        <button onClick={onDismiss} className="opacity-70 hover:opacity-100 cursor-pointer" aria-label="Dismiss">
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  );
};

export const LoadingState: React.FC<{ label?: string }> = ({ label = 'Loading data...' }) => (
  <div className="flex items-center justify-center py-16 text-slate-500 text-sm gap-2">
    <Loader2 className="w-4 h-4 animate-spin" />
    <span>{label}</span>
  </div>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="flex flex-col items-center justify-center py-14 px-6 text-center">
    <div className="w-10 h-10 rounded-full bg-slate-100 border border-slate-200 flex items-center justify-center text-slate-500 mb-3">
      {icon}
    </div>
    <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
    <p className="text-xs text-slate-500 max-w-sm mt-1">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);

export const Modal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  maxWidth?: string;
  children: React.ReactNode;
}> = ({ open, onClose, title, subtitle, maxWidth = 'max-w-lg', children }) => {
  const titleId = React.useId();
  const dialogRef = React.useRef<HTMLDivElement>(null);
  const previousFocusRef = React.useRef<HTMLElement | null>(null);

  React.useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement as HTMLElement | null;
    dialogRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      previousFocusRef.current?.focus?.();
    };
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-[1px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`bg-white rounded-lg border border-slate-200 shadow-xl w-full ${maxWidth} max-h-[90vh] flex flex-col focus:outline-none`}
      >
        <div className="flex items-start justify-between px-5 py-4 border-b border-slate-200">
          <div>
            <h2 id={titleId} className="text-base font-semibold text-slate-900">{title}</h2>
            {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 p-1 rounded cursor-pointer focus:outline-none focus:ring-2 focus:ring-blue-500/30"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
};

export const Field: React.FC<{
  label: string;
  hint?: string;
  children: React.ReactNode;
}> = ({ label, hint, children }) => (
  <label className="block space-y-1">
    <span className="text-xs font-medium text-slate-700">{label}</span>
    {children}
    {hint && <span className="block text-[11px] text-slate-500">{hint}</span>}
  </label>
);

export const inputCls =
  'w-full px-3 py-2 text-sm bg-white border border-[#D0D5DD] rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/25 focus:border-blue-600';

export function formatRelativeTime(iso?: string): string {
  if (!iso) return '—';
  const date = new Date(iso);
  const diff = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diff < 60) return `${Math.max(diff, 0)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return date.toLocaleString();
}
