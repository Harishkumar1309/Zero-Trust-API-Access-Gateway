import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { ThreatsPage } from '../pages/ThreatsPage';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import type { BlockedIp, ThreatAlert, UserProfile } from '../types';

vi.mock('../context/AuthContext', () => ({
  useAuth: vi.fn(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return {
    ...actual,
    api: {
      get: vi.fn(),
      post: vi.fn(),
      patch: vi.fn(),
      delete: vi.fn(),
    },
  };
});

const mockUseAuth = vi.mocked(useAuth);
const mockApiGet = vi.mocked(api.get);

const SAMPLE_THREATS: ThreatAlert[] = [
  {
    id: 'threat-1',
    tenantId: 'tenant-a',
    sourceIp: '198.51.100.42',
    threatType: 'BRUTE_FORCE',
    severity: 'HIGH',
    responseAction: 'TEMP_BLOCK',
    reason: 'Repeated authentication failures',
    occurrenceCount: 12,
    status: 'OPEN',
    createdAt: new Date().toISOString(),
  },
];

const SAMPLE_BLOCKED_IPS: BlockedIp[] = [
  {
    id: 'block-1',
    ipAddress: '203.0.113.99',
    reason: 'Global credential stuffing',
    createdAt: new Date().toISOString(),
  },
];

function makeUser(roles: string[], id = 'user-1'): UserProfile {
  return {
    id,
    email: 'user@zerogate.local',
    fullName: 'Test User',
    status: 'ACTIVE',
    roles,
    memberships: [],
    createdAt: new Date().toISOString(),
  };
}

function setAuth(user: UserProfile | null, loading = false) {
  mockUseAuth.mockReturnValue({
    user,
    loading,
    login: vi.fn(),
    logout: vi.fn(),
    refreshProfile: vi.fn(),
  });
}

describe('ThreatsPage role-aware API loading', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockApiGet.mockImplementation(async (url: string) => {
      if (url === '/security/threats') {
        return { data: SAMPLE_THREATS };
      }
      if (url === '/security/blocked-ips') {
        return { data: SAMPLE_BLOCKED_IPS };
      }
      throw new Error(`Unexpected GET ${url}`);
    });
  });

  it('does not issue API requests while auth state is still loading', () => {
    setAuth(null, true);
    render(<ThreatsPage />);
    expect(mockApiGet).not.toHaveBeenCalled();
  });

  it('requests both threats and global blocked IPs for PLATFORM_ADMIN', async () => {
    setAuth(makeUser(['PLATFORM_ADMIN'], 'admin-1'));
    render(<ThreatsPage />);

    expect(await screen.findByText('BRUTE_FORCE')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.99')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Block IP Address/i })).toBeInTheDocument();
    expect(mockApiGet).toHaveBeenCalledWith('/security/threats');
    expect(mockApiGet).toHaveBeenCalledWith('/security/blocked-ips');
    expect(mockApiGet).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('requests only threats and never requests blocked IPs for TENANT_ADMIN', async () => {
    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-1'));
    render(<ThreatsPage />);

    expect(await screen.findByText('BRUTE_FORCE')).toBeInTheDocument();
    expect(mockApiGet).toHaveBeenCalledWith('/security/threats');
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');
    expect(mockApiGet).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/Blocked IP Addresses/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Block IP Address/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('requests only threats and never requests blocked IPs for VIEWER', async () => {
    setAuth(makeUser(['VIEWER'], 'viewer-1'));
    render(<ThreatsPage />);

    expect(await screen.findByText('BRUTE_FORCE')).toBeInTheDocument();
    expect(mockApiGet).toHaveBeenCalledWith('/security/threats');
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');
    expect(mockApiGet).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/Blocked IP Addresses/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('treats missing, empty, or unknown roles as non-platform and never calls blocked-ips', async () => {
    const unknownUser = makeUser(['CUSTOM_ROLE'], 'unknown-1');
    const missingRolesUser = { ...makeUser([], 'missing-1'), roles: undefined as unknown as string[] };

    setAuth(unknownUser);
    const { rerender } = render(<ThreatsPage />);
    expect(await screen.findByText('BRUTE_FORCE')).toBeInTheDocument();
    expect(mockApiGet).toHaveBeenCalledTimes(1);
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');

    vi.clearAllMocks();
    setAuth(missingRolesUser);
    rerender(<ThreatsPage />);
    expect(await screen.findByText('BRUTE_FORCE')).toBeInTheDocument();
    expect(mockApiGet).toHaveBeenCalledTimes(1);
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');
    expect(screen.queryByText(/Blocked IP Addresses/i)).not.toBeInTheDocument();
  });

  it('does not trigger blocked-ips 403 error experience for tenant users even if backend would return 403', async () => {
    mockApiGet.mockImplementation(async (url: string) => {
      if (url === '/security/threats') {
        return { data: SAMPLE_THREATS };
      }
      const forbidden = Object.assign(new Error('Request failed with status code 403'), {
        isAxiosError: true,
        response: { status: 403, data: { message: 'Platform administrator role required' } },
      });
      throw forbidden;
    });

    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-2'));
    render(<ThreatsPage />);

    expect(await screen.findByText('BRUTE_FORCE')).toBeInTheDocument();
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.queryByText(/Platform administrator role required/i)).not.toBeInTheDocument();
  });

  it('displays an error banner when the threats API genuinely fails', async () => {
    mockApiGet.mockRejectedValueOnce(new Error('Threats service unavailable'));
    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-3'));
    render(<ThreatsPage />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Threats service unavailable');
    expect(mockApiGet).toHaveBeenCalledWith('/security/threats');
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');
  });

  it('clears stale global blocked-IP data when switching from PLATFORM_ADMIN to a tenant role', async () => {
    setAuth(makeUser(['PLATFORM_ADMIN'], 'admin-1'));
    const { rerender } = render(<ThreatsPage />);

    expect(await screen.findByText('203.0.113.99')).toBeInTheDocument();
    expect(screen.getByText(/Blocked IP Addresses \(1\)/i)).toBeInTheDocument();

    mockApiGet.mockClear();
    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-4'));
    rerender(<ThreatsPage />);

    await waitFor(() => {
      expect(screen.getByText('BRUTE_FORCE')).toBeInTheDocument();
      expect(screen.queryByText('203.0.113.99')).not.toBeInTheDocument();
      expect(screen.queryByText(/Blocked IP Addresses/i)).not.toBeInTheDocument();
    });
    expect(mockApiGet).toHaveBeenCalledWith('/security/threats');
    expect(mockApiGet).not.toHaveBeenCalledWith('/security/blocked-ips');
    expect(mockApiGet).toHaveBeenCalledTimes(1);
  });
});
