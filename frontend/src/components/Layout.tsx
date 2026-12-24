import React, { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Building2,
  FlaskConical,
  Gauge,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Route,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const navGroups = [
  {
    label: 'Monitor',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
      { to: '/events', label: 'Security Events', icon: ScrollText },
      { to: '/threats', label: 'Threat Detection', icon: ShieldAlert },
    ],
  },
  {
    label: 'Access Control',
    items: [
      { to: '/policies', label: 'Policy Engine', icon: ShieldCheck },
      { to: '/simulator', label: 'Policy Simulator', icon: FlaskConical },
      { to: '/clients', label: 'API Clients', icon: KeyRound },
      { to: '/rate-limits', label: 'Rate Limiting', icon: Gauge },
    ],
  },
  {
    label: 'Infrastructure',
    items: [
      { to: '/routes', label: 'Gateway Routes', icon: Route },
      { to: '/tenants', label: 'Tenants', icon: Building2 },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

export const Layout: React.FC = () => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#0B1220] text-[#CBD5E1] border-r border-[#1E2A40]">
      <div className="flex items-center justify-between h-14 px-4 border-b border-[#1E2A40]">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-sky-400">
            <Shield className="w-4 h-4" />
          </div>
          <div>
            <div className="text-sm font-semibold text-white tracking-tight leading-none">ZeroGate</div>
            <div className="text-[10px] font-mono text-[#7C8CA5] mt-0.5 tracking-wide">ZERO-TRUST GATEWAY</div>
          </div>
        </div>
        <button
          onClick={() => setMobileOpen(false)}
          className="lg:hidden text-slate-400 hover:text-white cursor-pointer"
          aria-label="Close navigation"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-2.5 py-4 space-y-5">
        {navGroups.map((group) => (
          <div key={group.label}>
            <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  onClick={() => setMobileOpen(false)}
                  className={({ isActive }) =>
                    `relative flex items-center gap-2.5 px-2.5 py-2 rounded-md text-[13px] font-medium transition-colors ${
                      isActive
                        ? 'bg-[#17253B] text-white'
                        : 'text-[#94A3B8] hover:bg-[#152033] hover:text-slate-100'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      {isActive && (
                        <span className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r bg-sky-400" />
                      )}
                      <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-sky-400' : 'text-[#64748B]'}`} />
                      <span>{label}</span>
                    </>
                  )}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-3 border-t border-[#1E2A40]">
        <div className="flex items-center gap-2.5 px-2 py-1.5 mb-2">
          <div className="w-7 h-7 rounded-full bg-[#1E2A40] text-sky-300 text-xs font-semibold flex items-center justify-center shrink-0">
            {(user?.fullName || 'A').charAt(0).toUpperCase()}
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-white truncate">{user?.fullName || 'Administrator'}</div>
            <div className="text-[11px] font-mono text-[#7C8CA5] truncate">{user?.roles?.[0] || 'USER'}</div>
          </div>
        </div>
        <button
          onClick={handleLogout}
          className="w-full flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white hover:bg-[#152033] rounded-md border border-[#1E2A40] transition-colors cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" />
          Sign out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F6F7F9]">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-60 h-full">{sidebarContent}</div>
          <div className="flex-1 bg-slate-900/50" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        {/* Top posture bar */}
        <header className="h-14 bg-white border-b border-[#E4E7EC] px-4 lg:px-6 flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 rounded-md text-slate-600 hover:bg-slate-100 cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-600">
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-medium">
                <Activity className="w-3 h-3" />
                Zero-Trust Enforcement Active
              </span>
              <span className="hidden sm:inline text-slate-300">|</span>
              <span className="hidden sm:inline font-mono text-[11px] text-slate-500">
                RS256 · Default DENY · Redis Token Bucket
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs text-slate-600">
            <span className="hidden md:inline font-mono text-[11px] text-slate-500">{user?.email}</span>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
