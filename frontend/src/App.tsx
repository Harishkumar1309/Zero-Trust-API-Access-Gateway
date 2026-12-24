import React, { Suspense } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';
import { LoadingState } from './components/ui';
import { LoginPage } from './pages/LoginPage';
import { NotFoundPage } from './pages/NotFoundPage';

const OverviewPage = React.lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const ApiClientsPage = React.lazy(() => import('./pages/ApiClientsPage').then((m) => ({ default: m.ApiClientsPage })));
const PoliciesPage = React.lazy(() => import('./pages/PoliciesPage').then((m) => ({ default: m.PoliciesPage })));
const PolicySimulatorPage = React.lazy(() => import('./pages/PolicySimulatorPage').then((m) => ({ default: m.PolicySimulatorPage })));
const RoutesPage = React.lazy(() => import('./pages/RoutesPage').then((m) => ({ default: m.RoutesPage })));
const TenantsPage = React.lazy(() => import('./pages/TenantsPage').then((m) => ({ default: m.TenantsPage })));
const SecurityEventsPage = React.lazy(() => import('./pages/SecurityEventsPage').then((m) => ({ default: m.SecurityEventsPage })));
const ThreatsPage = React.lazy(() => import('./pages/ThreatsPage').then((m) => ({ default: m.ThreatsPage })));
const RateLimitsPage = React.lazy(() => import('./pages/RateLimitsPage').then((m) => ({ default: m.RateLimitsPage })));
const SettingsPage = React.lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));

class ErrorBoundary extends React.Component<{ children: React.ReactNode }, { hasError: boolean }> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false };
  }
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-[#F6F7F9] p-6">
          <div className="bg-white border border-slate-200 rounded-lg p-8 max-w-md text-center">
            <h1 className="text-lg font-semibold text-slate-900">Something went wrong</h1>
            <p className="text-xs text-slate-500 mt-2">An unexpected UI error occurred. Reload to continue.</p>
            <button
              onClick={() => window.location.reload()}
              className="mt-4 px-4 py-2 text-xs font-medium bg-[#1D4ED8] text-white rounded-md cursor-pointer"
            >
              Reload Console
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) return <div className="min-h-screen flex items-center justify-center"><LoadingState label="Verifying session..." /></div>;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <BrowserRouter>
          <Suspense fallback={<div className="min-h-screen flex items-center justify-center"><LoadingState label="Loading console..." /></div>}>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route
                element={
                  <ProtectedRoute>
                    <Layout />
                  </ProtectedRoute>
                }
              >
                <Route path="/" element={<OverviewPage />} />
                <Route path="/clients" element={<ApiClientsPage />} />
                <Route path="/policies" element={<PoliciesPage />} />
                <Route path="/simulator" element={<PolicySimulatorPage />} />
                <Route path="/routes" element={<RoutesPage />} />
                <Route path="/tenants" element={<TenantsPage />} />
                <Route path="/events" element={<SecurityEventsPage />} />
                <Route path="/threats" element={<ThreatsPage />} />
                <Route path="/rate-limits" element={<RateLimitsPage />} />
                <Route path="/settings" element={<SettingsPage />} />
              </Route>
              <Route path="*" element={<NotFoundPage />} />
            </Routes>
          </Suspense>
        </BrowserRouter>
      </AuthProvider>
    </ErrorBoundary>
  );
}

export default App;
