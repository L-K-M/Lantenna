import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { tick } from 'svelte';

const spies = vi.hoisted(() => ({ run: vi.fn() }));
const stores = vi.hoisted(() => ({ scanStore: null as unknown as import('svelte/store').Writable<{
  interfaces: unknown[];
  selectedInterface: string | null;
}> }));

vi.mock('#lib/app/commands.ts', () => ({ run: spies.run }));
vi.mock('#lib/util/scanStore.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('#lib/util/scanStore.ts')>();
  const { writable } = await import('svelte/store');
  stores.scanStore = writable({
    interfaces: [
      { name: 'en0', ip: '192.168.1.23', cidr: 24, subnet: '192.168.1.0/24', host_count: 254, is_default_route: true }
    ],
    selectedInterface: 'en0|192.168.1.23'
  });
  return { ...actual, scanStore: stores.scanStore };
});

import WelcomePanel from './WelcomePanel.svelte';

beforeEach(() => {
  spies.run.mockClear();
  stores.scanStore.set({
    interfaces: [
      { name: 'en0', ip: '192.168.1.23', cidr: 24, subnet: '192.168.1.0/24', host_count: 254, is_default_route: true }
    ],
    selectedInterface: 'en0|192.168.1.23'
  });
});

describe('WelcomePanel', () => {
  it('explains the scan, names the interface and offers Scan Network', async () => {
    render(WelcomePanel);
    expect(screen.getByRole('region', { name: 'Welcome to Lantenna' })).toBeTruthy();
    expect(screen.getByText('Welcome to Lantenna')).toBeTruthy();
    expect(
      screen.getByText('Lantenna finds the computers, printers and other devices on your network.')
    ).toBeTruthy();
    expect(screen.getByText('This will search en0 (192.168.1.0/24).')).toBeTruthy();

    const button = screen.getByRole('button', { name: 'Scan Network' });
    expect(button.classList.contains('osm-default')).toBe(true);
    await fireEvent.click(button, { detail: 0 });
    expect(spies.run).toHaveBeenCalledExactlyOnceWith({ id: 'scan.toggle' });
  });

  it('follows the chosen interface and has a fallback without one', async () => {
    render(WelcomePanel);
    stores.scanStore.set({
      interfaces: [
        {
          name: 'en7',
          ip: '10.20.4.17',
          cidr: 16,
          subnet: '10.20.0.0/16',
          host_count: 65534,
          is_default_route: false
        }
      ],
      selectedInterface: 'en7|10.20.4.17'
    });
    await tick();
    expect(screen.getByText('This will search en7 (10.20.0.0/16).')).toBeTruthy();

    stores.scanStore.set({ interfaces: [], selectedInterface: null });
    await tick();
    expect(screen.getByText('Choose an interface above, then click Scan.')).toBeTruthy();
  });

  it('gives the button the Scan balloon description', async () => {
    render(WelcomePanel);
    const button = screen.getByRole('button', { name: 'Scan Network' });
    const describedBy = button.getAttribute('aria-describedby');
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy!)?.textContent).toContain('Searches the chosen network');
  });
});
