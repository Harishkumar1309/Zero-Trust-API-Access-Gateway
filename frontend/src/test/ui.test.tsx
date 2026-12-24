import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { BrowserRouter } from 'react-router-dom';
import { AlertBanner, Badge, Button, decisionVariant, EmptyState, MethodPill, Modal } from '../components/ui';
import { LoginPage } from '../pages/LoginPage';
import { NotFoundPage } from '../pages/NotFoundPage';
import { AuthProvider } from '../context/AuthContext';
import { getErrorMessage } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return {
    ...actual,
    api: {
      get: vi.fn().mockRejectedValue(new Error('unauth')),
      post: vi.fn(),
    },
    tokenStore: {
      getAccess: () => null,
      getRefresh: () => null,
      set: vi.fn(),
      clear: vi.fn(),
    },
  };
});

describe('ZeroGate UI Components', () => {
  it('maps security decisions and statuses to semantic badge variants', () => {
    expect(decisionVariant('ALLOW')).toBe('allow');
    expect(decisionVariant('UP')).toBe('allow');
    expect(decisionVariant('DENY')).toBe('deny');
    expect(decisionVariant('CRITICAL')).toBe('deny');
    expect(decisionVariant('RATE_LIMITED')).toBe('warn');
    expect(decisionVariant('WARNING')).toBe('warn');
    expect(decisionVariant('BLOCKED')).toBe('blocked');
    expect(decisionVariant('UNKNOWN')).toBe('neutral');
  });

  it('renders decision badge and HTTP method pill', () => {
    render(
      <div>
        <Badge variant="allow" mono>ALLOW</Badge>
        <MethodPill method="DELETE" />
      </div>
    );
    expect(screen.getByText('ALLOW')).toBeInTheDocument();
    expect(screen.getByText('DELETE')).toBeInTheDocument();
  });

  it('renders accessible alert banner and supports dismissal', () => {
    const onDismiss = vi.fn();
    render(<AlertBanner type="error" message="Cross-tenant access denied" onDismiss={onDismiss} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Cross-tenant access denied');
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/i }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
  });

  it('renders empty state and disables button while loading', () => {
    render(
      <EmptyState
        icon={<span>i</span>}
        title="No policies configured"
        description="Default DENY applies."
        action={<Button loading>Saving</Button>}
      />
    );
    expect(screen.getByText('No policies configured')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Saving/i })).toBeDisabled();
  });

  it('renders the enterprise login form with accessible fields', () => {
    render(
      <AuthProvider>
        <BrowserRouter>
          <LoginPage />
        </BrowserRouter>
      </AuthProvider>
    );
    expect(screen.getByText('Sign in to Console')).toBeInTheDocument();
    expect(screen.getByLabelText(/Email address/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Password/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Sign in securely/i })).toBeInTheDocument();
  });

  it('normalizes generic errors cleanly', () => {
    expect(getErrorMessage(new Error('Network down'))).toBe('Network down');
    expect(getErrorMessage(null, 'Fallback error')).toBe('Fallback error');
  });

  it('renders accessible dialog modal and closes on Escape key', () => {
    const onClose = vi.fn();
    render(
      <Modal open onClose={onClose} title="Create Policy">
        <p>Modal content</p>
      </Modal>
    );
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(dialog).toHaveAccessibleName('Create Policy');
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('renders dedicated 404 page with navigation back to overview', () => {
    render(
      <BrowserRouter>
        <NotFoundPage />
      </BrowserRouter>
    );
    expect(screen.getByText(/404 Not Found/i)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Back to Overview/i })).toHaveAttribute('href', '/');
  });
});
