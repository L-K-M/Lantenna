import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';

const spies = vi.hoisted(() => ({ run: vi.fn() }));

vi.mock('#lib/app/commands.ts', () => ({ run: spies.run }));

import WelcomePanel from './WelcomePanel.svelte';

beforeEach(() => {
  spies.run.mockClear();
});

describe('WelcomePanel', () => {
  it('explains the scan and offers a Scan Network button', async () => {
    render(WelcomePanel);
    expect(screen.getByRole('region', { name: 'Welcome to Lantenna' })).toBeTruthy();
    expect(screen.getByText('Welcome to Lantenna')).toBeTruthy();
    expect(
      screen.getByText('Lantenna finds the computers, printers and other devices on your network.')
    ).toBeTruthy();
    expect(screen.queryByText(/This will search/)).toBeNull();

    const button = screen.getByRole('button', { name: 'Scan Network' });
    expect(button.classList.contains('osm-default')).toBe(true);
    expect(button.hasAttribute('data-width')).toBe(false);
    await fireEvent.click(button, { detail: 0 });
    expect(spies.run).toHaveBeenCalledExactlyOnceWith({ id: 'scan.toggle' });
  });

  it('gives the button the Scan balloon description', async () => {
    render(WelcomePanel);
    const button = screen.getByRole('button', { name: 'Scan Network' });
    const describedBy = button.getAttribute('aria-describedby');
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy!)?.textContent).toContain('Searches the chosen network');
  });
});
