import React from 'react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import EncryptedGraphiteVault from './components/graphite-vault/EncryptedGraphiteVault';
import { vaultApi } from './services/vaultApi';

vi.mock('./services/vaultApi', () => ({
  vaultApi: {
    list: vi.fn(),
    categories: vi.fn(),
    read: vi.fn(),
    save: vi.fn(),
    favorite: vi.fn(),
    remove: vi.fn(),
    checkBreach: vi.fn(),
  },
}));

const sampleItems = [
  {
    id: 'cred-1',
    title: 'AWS Production Root',
    url: 'https://console.aws.amazon.com',
    username: 'AKIAIOSFODNN7PRODKEY',
    categoryId: 'cat-1',
    category: 'Cloud Infrastructure',
    favorite: true,
    updatedAt: '2026-11-24T14:22:00Z',
    strength: 'Strong',
  },
  {
    id: 'cred-2',
    title: 'Stripe Live Secret Key',
    url: 'https://dashboard.stripe.com',
    username: 'acct_1Nq8L2SecureVault',
    categoryId: 'cat-2',
    category: 'API Keys',
    favorite: false,
    updatedAt: '2026-11-18T17:45:00Z',
    strength: 'Weak',
  },
];

beforeEach(() => {
  vi.resetAllMocks();
  vaultApi.list.mockResolvedValue(sampleItems);
  vaultApi.categories.mockResolvedValue([
    { id: 'cat-1', name: 'Cloud Infrastructure' },
    { id: 'cat-2', name: 'API Keys' },
  ]);
  vaultApi.read.mockResolvedValue({
    ...sampleItems[0],
    password: 'decrypted-secret-value',
    notes: 'Rotate every 90 days.',
  });
  vaultApi.save.mockResolvedValue({});
  vaultApi.checkBreach.mockResolvedValue({ breached: false, count: 0 });
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue() },
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('EncryptedGraphiteVault (API-backed)', () => {
  test('loads real credentials and categories from vaultApi into 3-pane layout', async () => {
    render(<EncryptedGraphiteVault />);

    expect(await screen.findByRole('heading', { name: 'AWS Production Root' })).toBeInTheDocument();
    expect(screen.getByText(/Auto-locks in 4:5/)).toBeInTheDocument();
    const categoryNav = screen.getByLabelText('Vault categories');
    expect(within(categoryNav).getByRole('button', { name: /Cloud Infrastructure/i })).toBeInTheDocument();
    expect(within(categoryNav).getByRole('button', { name: /API Keys/i })).toBeInTheDocument();
  }, 15000);

  test('focuses search on Cmd+K and filters items', async () => {
    render(<EncryptedGraphiteVault />);
    await screen.findByRole('heading', { name: 'AWS Production Root' });

    const searchInput = screen.getByLabelText('Search vault items');
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(document.activeElement).toBe(searchInput);

    fireEvent.change(searchInput, { target: { value: 'Stripe' } });
    const itemList = screen.getByLabelText('Vault items');
    expect(within(itemList).getByText('Stripe Live Secret Key')).toBeInTheDocument();
    expect(within(itemList).queryByText('AWS Production Root')).not.toBeInTheDocument();
  });

  test('calls vaultApi.read to reveal masked secret and triggers 30s clipboard toast on copy', async () => {
    render(<EncryptedGraphiteVault />);
    await screen.findByRole('heading', { name: 'AWS Production Root' });

    expect(vaultApi.read).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Reveal password' }));
    await waitFor(() => expect(vaultApi.read).toHaveBeenCalledWith('cred-1'));
    expect(await screen.findByLabelText('Secret value')).toHaveTextContent('decrypted-secret-value');

    fireEvent.click(screen.getByRole('button', { name: 'Copy password' }));
    const toast = await screen.findByText(/Clipboard clears in/);
    expect(toast).toHaveTextContent(/Copied • Clipboard clears in (30|29)s/);
  });

  test('opens frosted-glass lock screen modal via Lock Vault and unlocks with master password', async () => {
    render(<EncryptedGraphiteVault />);
    await screen.findByRole('heading', { name: 'AWS Production Root' });

    fireEvent.click(screen.getByRole('button', { name: /Lock Vault/i }));
    expect(screen.getByRole('dialog', { name: 'Vault Locked' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'master-pass' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Unlock Vault/i }));

    expect(screen.queryByRole('dialog', { name: 'Vault Locked' })).not.toBeInTheDocument();
  });

  test('creates a new vault item via vaultApi.save', async () => {
    render(<EncryptedGraphiteVault />);
    await screen.findByRole('heading', { name: 'AWS Production Root' });

    fireEvent.click(screen.getByRole('button', { name: /New Item/i }));
    const dialog = screen.getByRole('dialog', { name: 'New Vault Item' });

    fireEvent.change(dialog.querySelector('input[placeholder*="GitHub"]'), {
      target: { value: 'Vercel Deploy Token' },
    });
    fireEvent.change(dialog.querySelector('input[placeholder*="user@domain.com"]'), {
      target: { value: 'vercel_prod_key' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create Item' }));

    await waitFor(() =>
      expect(vaultApi.save).toHaveBeenCalledWith(
        null,
        expect.objectContaining({
          title: 'Vercel Deploy Token',
          username: 'vercel_prod_key',
          categoryId: 'cat-1',
        })
      )
    );
  });
});
