import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SettingsPage } from '../pages/SettingsPage';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';
import type { SystemHealth, UserProfile } from '../types';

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
const mockApiPost = vi.mocked(api.post);

const SAMPLE_HEALTH: SystemHealth = {
  status: 'UP',
  timestamp: new Date().toISOString(),
  database: 'UP',
  redis: 'UP',
  gatewaySnapshotSynced: true,
  uptimeSeconds: 120,
  javaVersion: '21.0.13.1',
  memory: { usedMb: 128, totalMb: 256, maxMb: 512 },
};

function makeUser(roles: unknown, id = 'user-1'): UserProfile {
  return {
    id,
    email: 'user@zerogate.local',
    fullName: 'Test User',
    status: 'ACTIVE',
    roles: roles as string[],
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

describe('SettingsPage role-aware snapshot synchronization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockApiGet.mockResolvedValue({ data: SAMPLE_HEALTH });
    mockApiPost.mockResolvedValue({ data: { synced: true } });
  });

  it('makes no API requests while authentication is still loading', () => {
    setAuth(null, true);
    render(<SettingsPage />);

    expect(mockApiGet).not.toHaveBeenCalled();
    expect(mockApiPost).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: /Force Gateway Sync/i })).not.toBeInTheDocument();
  });

  it('allows PLATFORM_ADMIN to invoke snapshot synchronization and prevents duplicate in-flight requests', async () => {
    let resolveSync!: (value: { data: { synced: boolean } }) => void;
    mockApiPost.mockImplementationOnce(
      () => new Promise((resolve) => { resolveSync = resolve; })
    );

    setAuth(makeUser(['PLATFORM_ADMIN'], 'admin-1'));
    render(<SettingsPage />);

    const syncButton = await screen.findByRole('button', { name: /Force Gateway Sync/i });
    fireEvent.click(syncButton);
    fireEvent.click(syncButton);

    expect(mockApiPost).toHaveBeenCalledTimes(1);
    expect(mockApiPost).toHaveBeenCalledWith('/system/sync-snapshot');

    resolveSync({ data: { synced: true } });
    expect(await screen.findByText(/Control-plane snapshot re-published/i)).toBeInTheDocument();
    expect(mockApiGet).toHaveBeenCalledWith('/system/health');
  });

  it('hides snapshot synchronization from TENANT_ADMIN without error and keeps health & password change available', async () => {
    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-1'));
    render(<SettingsPage />);

    expect(await screen.findByText('PostgreSQL 16')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Force Gateway Sync/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Platform admin required for gateway snapshot sync/i)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Update Password/i })).toBeInTheDocument();
    expect(mockApiPost).not.toHaveBeenCalledWith('/system/sync-snapshot');
  });

  it('hides snapshot synchronization from VIEWER and never calls sync-snapshot', async () => {
    setAuth(makeUser(['VIEWER'], 'viewer-1'));
    render(<SettingsPage />);

    expect(await screen.findByText('PostgreSQL 16')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Force Gateway Sync/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Platform admin required for gateway snapshot sync/i)).toBeInTheDocument();
    expect(mockApiPost).not.toHaveBeenCalled();
  });

  it('fails closed for missing, empty, malformed, and unknown roles', async () => {
    const cases: unknown[] = [undefined, [], 'PLATFORM_ADMIN', [null, 42, 'CUSTOM_ROLE']];
    setAuth(makeUser(cases[0], 'edge-0'));
    const { rerender } = render(<SettingsPage />);

    for (let i = 0; i < cases.length; i++) {
      setAuth(makeUser(cases[i], `edge-${i}`));
      rerender(<SettingsPage />);
      await waitFor(() => {
        expect(screen.queryByRole('button', { name: /Force Gateway Sync/i })).not.toBeInTheDocument();
      });
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(mockApiPost).not.toHaveBeenCalledWith('/system/sync-snapshot');
    }
  });

  it('keeps unrelated Settings functionality (password change) usable for tenant users', async () => {
    mockApiPost.mockResolvedValueOnce({ data: {} });
    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-2'));
    render(<SettingsPage />);

    expect(await screen.findByText('PostgreSQL 16')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Current Password/i), { target: { value: 'OldPass123!' } });
    fireEvent.change(screen.getByLabelText(/New Password/i), { target: { value: 'NewStrongPass456!' } });
    fireEvent.click(screen.getByRole('button', { name: /Update Password/i }));

    expect(await screen.findByText(/Password updated and previous refresh tokens revoked/i)).toBeInTheDocument();
    expect(mockApiPost).toHaveBeenCalledTimes(1);
    expect(mockApiPost).toHaveBeenCalledWith('/auth/change-password', {
      currentPassword: 'OldPass123!',
      newPassword: 'NewStrongPass456!',
    });
    expect(mockApiPost).not.toHaveBeenCalledWith('/system/sync-snapshot');
  });

  it('removes privileged sync action and clears stale state when switching from PLATFORM_ADMIN to a tenant role', async () => {
    setAuth(makeUser(['PLATFORM_ADMIN'], 'admin-1'));
    const { rerender } = render(<SettingsPage />);

    const syncButton = await screen.findByRole('button', { name: /Force Gateway Sync/i });
    fireEvent.click(syncButton);
    expect(await screen.findByText(/Control-plane snapshot re-published/i)).toBeInTheDocument();

    mockApiPost.mockClear();
    setAuth(makeUser(['TENANT_ADMIN'], 'tenant-admin-3'));
    rerender(<SettingsPage />);

    await waitFor(() => {
      expect(screen.queryByRole('button', { name: /Force Gateway Sync/i })).not.toBeInTheDocument();
      expect(screen.queryByText(/Control-plane snapshot re-published/i)).not.toBeInTheDocument();
      expect(screen.getByText(/Platform admin required for gateway snapshot sync/i)).toBeInTheDocument();
    });
    expect(mockApiPost).not.toHaveBeenCalled();
  });

  it('displays genuine API errors when snapshot sync fails for PLATFORM_ADMIN', async () => {
    mockApiPost.mockRejectedValueOnce(new Error('Redis snapshot publish failed'));
    setAuth(makeUser(['PLATFORM_ADMIN'], 'admin-2'));
    render(<SettingsPage />);

    const syncButton = await screen.findByRole('button', { name: /Force Gateway Sync/i });
    fireEvent.click(syncButton);

    expect(await screen.findByRole('alert')).toHaveTextContent('Redis snapshot publish failed');
    expect(mockApiPost).toHaveBeenCalledWith('/system/sync-snapshot');
  });
});
