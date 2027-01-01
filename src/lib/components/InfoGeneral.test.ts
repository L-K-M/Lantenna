// Owner: unit C (spec 8.4): the General panel renders its values (stale
// favorites included) and its name field commits on Return, focusout and
// a selection change, and reverts on Escape (2.7).
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { tick } from 'svelte';
import { NARROW_WINDOW_QUERY } from '#lib/app/layout.ts';
import { formatLongDate } from '#lib/util/format.ts';
import { makePorts } from '../../test/hosts';
import { fingerprint, host, hostRow } from './hostRow.fixture';
import InfoGeneral from './InfoGeneral.svelte';

const store = vi.hoisted(() => ({
  setCustomName: vi.fn(),
  toggleFavorite: vi.fn(),
  toggleHidden: vi.fn()
}));
vi.mock('#lib/util/scanStore.ts', () => ({ scanStore: store }));

const printer = hostRow();
const router = hostRow(host({ ip: '192.168.1.1', name: 'router', fingerprint: null, open_ports: [] }));

function nameField(): HTMLInputElement {
  return screen.getByRole('textbox', { name: 'Name' });
}

/** Type into the field as the reader would: focus, then input. */
async function typeName(text: string): Promise<HTMLInputElement> {
  const field = nameField();
  await fireEvent.focusIn(field);
  await fireEvent.input(field, { target: { value: text } });
  return field;
}

function value(label: string): string | null | undefined {
  const labelEl = screen.getByText(`${label}:`);
  return labelEl.nextElementSibling?.textContent;
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('without a selection', () => {
  it('shows only the prompt', () => {
    render(InfoGeneral, { props: { row: null } });
    const prompt = screen.getByText('Select a host to see its information.');
    expect(prompt.hidden).toBe(false);
    expect(screen.queryByRole('textbox')).toBeNull();
  });
});

describe('values', () => {
  it('shows the Get Info fields', () => {
    render(InfoGeneral, { props: { row: printer } });

    expect(screen.getByText('Select a host to see its information.').hidden).toBe(true);
    expect(screen.getByRole('img', { name: 'Printer' })).toBeTruthy();
    expect(value('IP Address')).toBe('192.168.1.31');
    expect(value('MAC Address')).toBe('30:05:5C:12:34:56');
    expect(value('Vendor')).toBe('Brother Industries, Ltd.');
    expect(value('Detected Name')).toBe('BRN30055C123456.local');
    expect(value('DNS Name')).toBe('None');
    expect(value('Reachable')).toBe('Yes');
    expect(value('Last Seen')).toBe(formatLongDate('2026-09-27T13:42:00Z'));
  });

  it('shows the DNS name kept when an announced name won', () => {
    render(InfoGeneral, {
      props: {
        row: hostRow(
          host({ name: 'Office Laser Printer', name_source: 'mdns', dns_name: 'printer.home.arpa' })
        )
      }
    });

    expect(value('Detected Name')).toBe('Office Laser Printer');
    expect(value('DNS Name')).toBe('printer.home.arpa');
  });

  it('shows a hostile detected name as text, never as markup', () => {
    const { container } = render(InfoGeneral, {
      props: { row: hostRow(host({ name: '<img src=x onerror=alert(1)>', name_source: 'mdns' })) }
    });

    expect(value('Detected Name')).toBe('<img src=x onerror=alert(1)>');
    expect(container.querySelector('img')).toBeNull();
  });

  it('fills in what is unknown', () => {
    render(InfoGeneral, {
      props: {
        row: hostRow(host({ name: null, reachable: false, last_seen: '', fingerprint: null }), { vendorFull: 'Unknown' })
      }
    });

    expect(value('MAC Address')).toBe('Unknown');
    expect(value('Vendor')).toBe('Unknown');
    expect(value('Detected Name')).toBe('None');
    expect(value('DNS Name')).toBe('None');
    expect(value('Reachable')).toBe('No');
    expect(value('Last Seen')).toBe('--');
  });

  it('shows the model’s full vendor name (hostModel.test.ts has its rule)', async () => {
    const privateMac = host({ fingerprint: fingerprint({ vendor: null, mac_address: '3a:11:22:33:44:55' }) });
    const { rerender } = render(InfoGeneral, { props: { row: hostRow(privateMac, { vendorFull: 'Private address' }) } });
    expect(value('Vendor')).toBe('Private address');

    await rerender({ row: hostRow(host(), { vendorFull: 'Synology' }) });
    expect(value('Vendor')).toBe('Synology');
  });

  it('says a stale favorite was not found in the last scan', () => {
    render(InfoGeneral, { props: { row: hostRow(host(), { stale: true, favorite: true }) } });
    expect(value('Reachable')).toBe('No (not found in the last scan)');
  });

  it('says why the host is listed in the Reachable row', async () => {
    const tcp = host({ discovered_via: { method: 'tcp', port: 443 } });
    const { rerender } = render(InfoGeneral, { props: { row: hostRow(tcp) } });
    expect(value('Reachable')).toBe('Yes (port 80)');

    await rerender({ row: hostRow(host({ open_ports: [], discovered_via: { method: 'arp' } })) });
    expect(value('Reachable')).toBe('Yes (no port answered)');

    await rerender({ row: hostRow(host({ open_ports: [], discovered_via: { method: 'ping' } })) });
    expect(value('Reachable')).toBe('Yes (answered a ping)');
  });

  it('lists the services worth a look, and nothing for a quiet host', () => {
    const { unmount } = render(InfoGeneral, { props: { row: hostRow(host()) } });
    expect(screen.queryByText(/Worth a look/)).toBeNull();
    unmount();

    const telnet = host({ open_ports: makePorts([23, 'telnet'], [80, 'http']) });
    render(InfoGeneral, { props: { row: hostRow(telnet) } });
    expect(screen.getByText('Worth a look (1):')).toBeTruthy();
    expect(screen.getByText('Telnet sends passwords in the clear.')).toBeTruthy();
  });

  it('counts all hints and keeps every one reachable when eight apply', () => {
    const many = host({
      open_ports: makePorts(
        [21, 'ftp'],
        [23, 'telnet'],
        [2375, 'docker'],
        [3389, 'rdp'],
        [5900, 'vnc'],
        [6379, 'redis'],
        [9200, 'elasticsearch'],
        [27017, 'mongodb']
      )
    });
    const { container } = render(InfoGeneral, { props: { row: hostRow(many) } });
    expect(screen.getByText('Worth a look (8):')).toBeTruthy();
    expect(container.querySelectorAll('.lan-caution-line')).toHaveLength(8);
    expect(container.querySelector('.lan-cautions-scroll')!.getAttribute('tabindex')).toBe('0');
  });
});

describe('narrow inspector', () => {
  it('drops the current year only at the shared breakpoint', async () => {
    const listeners = new Set<(e: MediaQueryListEvent) => void>();
    const mql = {
      matches: false,
      addEventListener: (_type: string, fn: (e: MediaQueryListEvent) => void) => listeners.add(fn),
      removeEventListener: (_type: string, fn: (e: MediaQueryListEvent) => void) => listeners.delete(fn)
    };
    const original = window.matchMedia;
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      writable: true,
      value: (query: string) => {
        expect(query).toBe(NARROW_WINDOW_QUERY);
        return mql as unknown as MediaQueryList;
      }
    });

    try {
      const now = new Date();
      const seen = new Date(now.getFullYear(), 11, 30, 9, 37).toISOString();
      const row = hostRow(host({ last_seen: seen }));
      const { unmount } = render(InfoGeneral, { props: { row } });

      expect(value('Last Seen')).toBe(formatLongDate(seen));
      expect(value('Last Seen')).toContain(String(now.getFullYear()));

      mql.matches = true;
      for (const fn of [...listeners]) fn({ matches: true } as MediaQueryListEvent);
      await tick();
      expect(value('Last Seen')).toBe(formatLongDate(seen, { omitCurrentYear: true }));
      expect(value('Last Seen')).not.toContain(String(now.getFullYear()));

      mql.matches = false;
      for (const fn of [...listeners]) fn({ matches: false } as MediaQueryListEvent);
      await tick();
      expect(value('Last Seen')).toBe(formatLongDate(seen));
      expect(value('Last Seen')).toContain(String(now.getFullYear()));

      unmount();
      expect(listeners.size).toBe(0);
    } finally {
      Object.defineProperty(window, 'matchMedia', { configurable: true, writable: true, value: original });
    }
  });

  it('shortens the note about a favorite that was not found', async () => {
    const original = window.matchMedia;
    const media = { matches: true, addEventListener: () => {}, removeEventListener: () => {} };
    Object.defineProperty(window, 'matchMedia', { configurable: true, writable: true, value: () => media });

    try {
      render(InfoGeneral, { props: { row: hostRow(host(), { stale: true, favorite: true }) } });
      await tick();
      expect(value('Reachable')).toBe('No (not in last scan)');
    } finally {
      Object.defineProperty(window, 'matchMedia', { configurable: true, writable: true, value: original });
    }
  });
});

describe('checkboxes', () => {
  it('show and toggle Favorite and Hidden', async () => {
    render(InfoGeneral, { props: { row: hostRow(host(), { favorite: true }) } });
    const favorite = screen.getByRole('checkbox', { name: 'Favorite' }) as HTMLInputElement;
    const hidden = screen.getByRole('checkbox', { name: 'Hidden' }) as HTMLInputElement;
    expect(favorite.checked).toBe(true);
    expect(hidden.checked).toBe(false);

    await fireEvent.click(favorite);
    await fireEvent.click(hidden);
    expect(store.toggleFavorite).toHaveBeenCalledWith('192.168.1.31');
    expect(store.toggleHidden).toHaveBeenCalledWith('192.168.1.31');
  });
});

describe('the name field', () => {
  it('shows the custom name, else the detected name without .local, else nothing', async () => {
    const { rerender } = render(InfoGeneral, { props: { row: hostRow(host(), { customName: 'Office Printer' }) } });
    expect(nameField().value).toBe('Office Printer');

    await rerender({ row: printer });
    expect(nameField().value).toBe('BRN30055C123456');

    await rerender({ row: hostRow(host({ name: null })) });
    expect(nameField().value).toBe('');
    expect(nameField().placeholder).toBe('');
  });

  it('commits on Return, trimmed, without letting Return reach Open', async () => {
    render(InfoGeneral, { props: { row: printer } });
    const field = await typeName('  Office Printer ');

    const notPrevented = await fireEvent.keyDown(field, { key: 'Enter' });

    expect(notPrevented).toBe(false);
    expect(store.setCustomName).toHaveBeenCalledWith('192.168.1.31', 'Office Printer');
    expect(field.value).toBe('Office Printer');
  });

  it('clears the custom name when emptied, showing the detected name again', async () => {
    render(InfoGeneral, { props: { row: hostRow(host(), { customName: 'Office Printer' }) } });
    const field = await typeName('');
    await fireEvent.keyDown(field, { key: 'Enter' });

    expect(store.setCustomName).toHaveBeenCalledWith('192.168.1.31', '');
    expect(field.value).toBe('BRN30055C123456');
  });

  it('leaves the detected name alone when it is committed unchanged', async () => {
    render(InfoGeneral, { props: { row: printer } });
    const field = await typeName(' BRN30055C123456 ');
    await fireEvent.keyDown(field, { key: 'Enter' });
    await fireEvent.focusOut(field);

    expect(store.setCustomName).not.toHaveBeenCalled();
    expect(field.value).toBe('BRN30055C123456');
  });

  it('commits when the field loses the keyboard', async () => {
    render(InfoGeneral, { props: { row: printer } });
    const field = await typeName('Office Printer');
    await fireEvent.focusOut(field);
    expect(store.setCustomName).toHaveBeenCalledWith('192.168.1.31', 'Office Printer');
  });

  it('reverts to the value it had on focus with Escape, and commits nothing', async () => {
    render(InfoGeneral, { props: { row: hostRow(host(), { customName: 'Office Printer' }) } });
    const field = await typeName('Office Pri');

    const notPrevented = await fireEvent.keyDown(field, { key: 'Escape' });
    await fireEvent.focusOut(field);

    expect(notPrevented).toBe(false);
    expect(field.value).toBe('Office Printer');
    expect(store.setCustomName).not.toHaveBeenCalled();
  });

  it('keeps the draft when an open balloon took the Escape', async () => {
    render(InfoGeneral, { props: { row: printer } });
    const field = await typeName('Office Pri');

    // Osmium's balloon closes on Escape and only calls preventDefault.
    const taken = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    taken.preventDefault();
    field.dispatchEvent(taken);
    await tick();
    expect(field.value).toBe('Office Pri');

    await fireEvent.keyDown(field, { key: 'Escape' });
    expect(field.value).toBe('BRN30055C123456');
  });

  it('keeps a name committed with Return when Escape follows', async () => {
    const { rerender } = render(InfoGeneral, { props: { row: printer } });
    const field = await typeName('Office Printer');
    await fireEvent.keyDown(field, { key: 'Enter' });
    // The model feeds the new name back, as scanStore would.
    await rerender({ row: hostRow(host(), { customName: 'Office Printer' }) });

    await fireEvent.keyDown(field, { key: 'Escape' });
    await fireEvent.focusOut(field);

    expect(field.value).toBe('Office Printer');
    expect(store.setCustomName).toHaveBeenCalledTimes(1);
    expect(store.setCustomName).toHaveBeenCalledWith('192.168.1.31', 'Office Printer');
  });

  it('reverts to a name a menu set while the field had the keyboard', async () => {
    const named = hostRow(host(), { customName: 'Office Printer' });
    const { rerender } = render(InfoGeneral, { props: { row: named } });

    // Clear Custom Name while the field is focused and untouched.
    const field = nameField();
    await fireEvent.focusIn(field);
    await rerender({ row: printer });
    await fireEvent.keyDown(field, { key: 'Escape' });
    await fireEvent.focusOut(field);
    expect(field.value).toBe('BRN30055C123456');

    // The same with an edit in progress.
    await rerender({ row: named });
    await typeName('Office');
    await rerender({ row: printer });
    await fireEvent.keyDown(field, { key: 'Escape' });
    await fireEvent.focusOut(field);
    expect(field.value).toBe('BRN30055C123456');

    expect(store.setCustomName).not.toHaveBeenCalled();
  });

  it('commits a draft to its own host when the selection changes', async () => {
    const { rerender } = render(InfoGeneral, { props: { row: printer } });
    await typeName('Office Printer');

    await rerender({ row: router });

    expect(store.setCustomName).toHaveBeenCalledWith('192.168.1.31', 'Office Printer');
    expect(nameField().value).toBe('router');
  });

  it('commits a draft when the selection goes away', async () => {
    const { rerender } = render(InfoGeneral, { props: { row: printer } });
    await typeName('Office Printer');

    await rerender({ row: null });

    expect(store.setCustomName).toHaveBeenCalledWith('192.168.1.31', 'Office Printer');
  });

  it('follows the model while untouched, and keeps an edit in progress', async () => {
    const named = hostRow(host(), { customName: 'Office Printer' });
    const { rerender } = render(InfoGeneral, { props: { row: named } });

    // Clear Custom Name from a menu: the field shows the detected name.
    await rerender({ row: printer });
    expect(nameField().value).toBe('BRN30055C123456');

    // A rescan updates the host while the reader types: the draft stays.
    await typeName('Office');
    await rerender({ row: hostRow(host({ name: 'BRN30055C123456.lan' })) });
    expect(nameField().value).toBe('Office');
    expect(store.setCustomName).not.toHaveBeenCalled();
  });

  it('takes the keyboard for Rename…, its text selected', async () => {
    const { component } = render(InfoGeneral, { props: { row: printer } });
    component.focusName();

    const field = nameField();
    expect(document.activeElement).toBe(field);
    expect([field.selectionStart, field.selectionEnd]).toEqual([0, 'BRN30055C123456'.length]);
  });
});
