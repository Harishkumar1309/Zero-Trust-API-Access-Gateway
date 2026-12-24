import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';
import { LoadingState } from './components/ui';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { ApiClientsPage } from './pages/ApiClientsPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { PolicySimulatorPage } from './pages/PolicySimulatorPage';
import { RoutesPage } from './pages/RoutesPage';
import { TenantsPage } from './pages/TenantsPage';
import { SecurityEventsPage } from './pages/SecurityEventsPage';
import { ThreatsPage } from './pages/ThreatsPage';
import { RateLimitsPage } from './pages/RateLimitsPage';
import { SettingsPage } from './pages/SettingsPage';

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
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ErrorBoundary>
  );
}

export default App;
