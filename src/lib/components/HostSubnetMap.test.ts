import { fireEvent, render } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get, writable } from 'svelte/store';
import type { HostModel } from '#lib/app/hostModel.ts';
import type { NetworkInterface } from '#lib/types.ts';
import type { ScanStoreState } from '#lib/util/scanStore.ts';
import { host, hostRow } from './hostRow.fixture';

const fake = vi.hoisted(() => ({
  store: null as unknown as import('svelte/store').Writable<ScanStoreState>,
  model: null as unknown as import('svelte/store').Writable<HostModel>,
  setSelectedHost: vi.fn(),
  toggleFavorite: vi.fn(),
  openHost: vi.fn(async () => {}),
  openHostMenu: vi.fn(),
  openViewMenu: vi.fn()
}));

const EN0: NetworkInterface = {
  name: 'en0',
  ip: '192.168.1.23',
  cidr: 24,
  subnet: '192.168.1.0/24',
  host_count: 254,
  is_default_route: true
};

const hostA = hostRow(host({ ip: '192.168.1.10', name: 'nas.local' }), { listName: 'nas.local', kind: 'NAS/Storage' });
const hostB = hostRow(host({ ip: '192.168.1.31', name: 'printer.local', open_ports: [] }), {
  listName: 'printer.local',
  kind: 'Printer'
});
const hostC = hostRow(host({ ip: '192.168.1.91', name: 'docker.lan', open_ports: [] }), {
  listName: 'docker.lan',
  kind: 'Server'
});

function makeStore(over: Partial<ScanStoreState> = {}): ScanStoreState {
  return {
    interfaces: [EN0],
    selectedInterface: 'en0|192.168.1.23',
    scanApproach: 'balanced',
    hosts: [],
    newHostIps: [],
    customNames: {},
    favoriteIps: [],
    hiddenIps: [],
    showHiddenEntries: false,
    staleFavoriteIps: [],
    scanning: false,
    stopping: false,
    pendingIps: [],
    loading: false,
    error: null,
    query: '',
    selectedHostIp: null,
    lastScanAt: null,
    lastScanCancelled: false,
    ...over
  };
}

vi.mock('#lib/util/scanStore.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('#lib/util/scanStore.ts')>();
  const { writable } = await import('svelte/store');
  const store = writable({
    interfaces: [{ name: 'en0', ip: '192.168.1.23', cidr: 24, subnet: '192.168.1.0/24', host_count: 254, is_default_route: true }],
    selectedInterface: 'en0|192.168.1.23',
    scanApproach: 'balanced',
    hosts: [],
    newHostIps: [],
    customNames: {},
    favoriteIps: [],
    hiddenIps: [],
    showHiddenEntries: false,
    staleFavoriteIps: [],
    scanning: false,
    stopping: false,
    pendingIps: [],
    loading: false,
    error: null,
    query: '',
    selectedHostIp: null,
    lastScanAt: null,
    lastScanCancelled: false
  } as ScanStoreState);
  fake.store = store;
  return {
    ...actual,
    scanStore: {
      subscribe: store.subscribe,
      setSelectedHost: (ip: string | null) => {
        fake.setSelectedHost(ip);
        store.update((s) => ({ ...s, selectedHostIp: ip }));
      },
      toggleFavorite: (ip: string) => fake.toggleFavorite(ip)
    }
  };
});

vi.mock('#lib/app/hostModel.ts', async () => {
  const { host, hostRow } = await import('./hostRow.fixture');
  const rows = [
    hostRow(host({ ip: '192.168.1.10', name: 'nas.local' }), { listName: 'nas.local', kind: 'NAS/Storage' }),
    hostRow(host({ ip: '192.168.1.31', name: 'printer.local', open_ports: [] }), {
      listName: 'printer.local',
      kind: 'Printer'
    }),
    hostRow(host({ ip: '192.168.1.91', name: 'docker.lan', open_ports: [] }), {
      listName: 'docker.lan',
      kind: 'Server'
    })
  ];
  const model = writable<HostModel>({
    rows,
    universe: rows.length,
    newCount: 0,
    hiddenCount: 0,
    selected: null,
    loading: false,
    loadingText: 'Scanning…',
    emptyText: 'No hosts yet. Click Scan to search your network.',
    welcome: false
  });
  fake.model = model;
  return { hostModel: model };
});

vi.mock('#lib/app/actions.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#lib/app/actions.ts')>()),
  openHost: fake.openHost
}));
vi.mock('#lib/app/contextMenus.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('#lib/app/contextMenus.ts')>()),
  openHostMenu: fake.openHostMenu,
  openViewMenu: fake.openViewMenu
}));

import HostSubnetMap from './HostSubnetMap.svelte';
import { activeView } from '#lib/app/views.ts';

function cells(container: HTMLElement): HTMLElement[] {
  return [...container.querySelectorAll<HTMLElement>('.lan-map-cell')];
}

function cellOf(container: HTMLElement, ip: string): HTMLElement {
  const cell = container.querySelector<HTMLElement>(`.lan-map-cell[data-ip="${ip}"]`);
  if (!cell) throw new Error(`no cell for ${ip}`);
  return cell;
}

function setStore(over: Partial<ScanStoreState>): void {
  fake.store.set({ ...makeStore(), ...over });
}

function setRows(rows: typeof hostA[]): void {
  fake.model.update((m) => ({ ...m, rows }));
}

beforeEach(() => {
  vi.clearAllMocks();
  setStore({});
  setRows([hostA, hostB, hostC]);
  activeView.set(null);
});

afterEach(() => {
  activeView.set(null);
});

describe('map', () => {
  it('draws one cell for every address of the /24, hosts and the local computer', () => {
    const { container, unmount } = render(HostSubnetMap);
    expect(cells(container)).toHaveLength(256);
    expect(container.querySelector('.lan-map-title')?.textContent).toBe('192.168.1.0/24');
    expect(container.querySelectorAll('.lan-map-host')).toHaveLength(3);
    expect(cellOf(container, '192.168.1.23').classList.contains('lan-map-self')).toBe(true);
    expect(cellOf(container, '192.168.1.23').querySelector('.lan-map-self-mark')).not.toBeNull();
    expect(cellOf(container, '192.168.1.31').getAttribute('aria-label')).toContain('printer.local');
    expect(cellOf(container, '192.168.1.31').querySelector('.lan-map-icon')).not.toBeNull();
    expect(container.querySelector('.lan-map-grid')?.getAttribute('aria-label')).toBe('Subnet map of 192.168.1.0/24');
    expect([...container.querySelectorAll('.lan-map-rows span')].map((s) => s.textContent)).toEqual(
      Array.from({ length: 16 }, (_, row) => `.${row * 16}`)
    );
    expect(cellOf(container, '192.168.1.99').getAttribute('aria-label')).toBe('192.168.1.99: no host found');
    expect(container.querySelector('.lan-map-caption')?.hasAttribute('role')).toBe(false);
    unmount();
  });

  it('marks filtered-out hosts as taken, without an icon, and names the address', async () => {
    setStore({ hosts: [host({ ip: '192.168.1.57' })], selectedHostIp: '192.168.1.10' });
    const { container } = render(HostSubnetMap);
    const cell = cellOf(container, '192.168.1.57');
    expect(cell.classList.contains('lan-map-taken')).toBe(true);
    expect(cell.classList.contains('lan-map-host')).toBe(false);
    expect(cell.querySelector('.lan-map-icon')).toBeNull();
    expect(cell.hasAttribute('data-host')).toBe(false);
    expect(cell.getAttribute('aria-label')).toBe('192.168.1.57: a host that is not shown');

    await fireEvent.pointerOver(cell);
    await tick();
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('192.168.1.57: a host that is not shown');
    await fireEvent.pointerLeave(container.querySelector('.lan-map-grid')!);
    await fireEvent.pointerDown(cell, { button: 0 });
    await tick();
    expect(fake.setSelectedHost).toHaveBeenCalledWith(null);
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('192.168.1.57: a host that is not shown');
  });

  it('counts hosts outside the shown /24', async () => {
    setStore({
      hosts: [
        host({ ip: '192.168.1.10' }),
        host({ ip: '10.0.0.1' }),
        host({ ip: '10.0.0.2' }),
        host({ ip: '10.0.0.3' })
      ]
    });
    const { container } = render(HostSubnetMap);
    expect(container.textContent).toContain('3 hosts are outside this block.');

    setStore({ hosts: [host({ ip: '10.0.0.1' })] });
    await tick();
    expect(container.textContent).toContain('1 host is outside this block.');
  });

  it('explains the containing /24 when the interface subnet is larger', () => {
    const en7 = { ...EN0, name: 'en7', ip: '10.20.4.17', cidr: 16, subnet: '10.20.0.0/16' };
    setStore({ interfaces: [en7], selectedInterface: 'en7|10.20.4.17' });
    setRows([]);
    const { container } = render(HostSubnetMap);
    expect(container.querySelector('.lan-map-title')?.textContent).toBe('10.20.4.0/24');
    expect(container.textContent).toContain('showing this /24 of 10.20.0.0/16');
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('No hosts yet. Click Scan to search your network.');
  });

  it('asks for an interface when there is none, then registers the map when one arrives', async () => {
    setStore({ interfaces: [], selectedInterface: null });
    const { container } = render(HostSubnetMap);
    expect(container.textContent).toContain('Choose a network interface to see its map.');
    expect(container.querySelectorAll('.lan-map-cell')).toHaveLength(0);
    expect(get(activeView)).toBeNull();

    setStore({ interfaces: [EN0], selectedInterface: 'en0|192.168.1.23' });
    await tick();
    expect(container.querySelectorAll('.lan-map-cell')).toHaveLength(256);
    expect(get(activeView)?.element).toBe(container.querySelector('.lan-map-grid'));
  });
});

describe('selection and pointer', () => {
  it('selects a host on a press and opens it on a double-click', async () => {
    const { container } = render(HostSubnetMap);
    const cell = cellOf(container, '192.168.1.31');

    await fireEvent.pointerDown(cell, { button: 0 });
    expect(fake.setSelectedHost).toHaveBeenCalledWith('192.168.1.31');
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.31');
    expect(cell.classList.contains('lan-map-selected')).toBe(true);

    await fireEvent.dblClick(cell);
    expect(fake.openHost).toHaveBeenCalledWith('192.168.1.31');
  });

  it('shows the selected or pointed host in the caption', async () => {
    const { container } = render(HostSubnetMap);
    setStore({ selectedHostIp: '192.168.1.91' });
    await tick();
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('docker.lan — 192.168.1.91');

    await fireEvent.pointerOver(cellOf(container, '192.168.1.31'));
    await tick();
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('printer.local — 192.168.1.31');
    await fireEvent.pointerLeave(container.querySelector('.lan-map-grid')!);
    await tick();
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('docker.lan — 192.168.1.91');
  });

  it('names an empty cell on hover or selection', async () => {
    setStore({ selectedHostIp: '192.168.1.10' });
    const { container } = render(HostSubnetMap);
    const empty = cellOf(container, '192.168.1.99');

    await fireEvent.pointerOver(empty);
    await tick();
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('192.168.1.99: no host found');
    await fireEvent.pointerLeave(container.querySelector('.lan-map-grid')!);
    await fireEvent.pointerDown(empty, { button: 0 });
    await tick();
    expect(fake.setSelectedHost).toHaveBeenCalledWith(null);
    expect(empty.classList.contains('lan-map-selected')).toBe(true);
    expect(container.querySelector('.lan-map-caption')?.textContent).toBe('192.168.1.99: no host found');
  });

  it('opens host and empty-cell contextual menus', async () => {
    const { container } = render(HostSubnetMap);
    await fireEvent.contextMenu(cellOf(container, '192.168.1.10'), { clientX: 20, clientY: 30 });
    expect(fake.openHostMenu).toHaveBeenCalledWith('192.168.1.10', { x: 20, y: 30 });
    expect(fake.openViewMenu).not.toHaveBeenCalled();

    await fireEvent.contextMenu(cellOf(container, '192.168.1.99'), { clientX: 40, clientY: 50 });
    expect(fake.openViewMenu).toHaveBeenCalledWith({ x: 40, y: 50 });
  });
});

describe('keyboard', () => {
  it('moves between hosts spatially, opens, favorites and opens the menu', async () => {
    const { container } = render(HostSubnetMap);
    const grid = container.querySelector<HTMLElement>('.lan-map-grid')!;

    await fireEvent.keyDown(grid, { key: 'Home' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.10');
    expect(document.activeElement).toBe(cellOf(container, '192.168.1.10'));

    await fireEvent.keyDown(document.activeElement!, { key: 'ArrowRight' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.31');
    // No host to the right of .31: stay put.
    await fireEvent.keyDown(document.activeElement!, { key: 'ArrowRight' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.31');
    await fireEvent.keyDown(document.activeElement!, { key: 'ArrowDown' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.91');
    await fireEvent.keyDown(document.activeElement!, { key: 'Home' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.10');
    await fireEvent.keyDown(document.activeElement!, { key: 'End' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.91');

    await fireEvent.keyDown(document.activeElement!, { key: 'Enter' });
    expect(fake.openHost).toHaveBeenCalledWith('192.168.1.91');
    await fireEvent.keyDown(document.activeElement!, { key: ' ', repeat: true });
    expect(fake.toggleFavorite).not.toHaveBeenCalled();
    await fireEvent.keyDown(document.activeElement!, { key: ' ' });
    expect(fake.toggleFavorite).toHaveBeenCalledWith('192.168.1.91');

    await fireEvent.keyDown(document.activeElement!, { key: 'ContextMenu' });
    expect(fake.openHostMenu).toHaveBeenCalledWith('192.168.1.91', expect.any(Object));
  });

  it('moves up and down to the nearest host on that side', async () => {
    const { container } = render(HostSubnetMap);
    const grid = container.querySelector<HTMLElement>('.lan-map-grid')!;
    await fireEvent.keyDown(grid, { key: 'End' });
    await fireEvent.keyDown(document.activeElement!, { key: 'ArrowUp' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.10');
    await fireEvent.keyDown(document.activeElement!, { key: 'ArrowDown' });
    expect(get(fake.store).selectedHostIp).toBe('192.168.1.91');
  });
});

describe('view api', () => {
  it('focuses the selected host and tracks the view while mounted', () => {
    setStore({ selectedHostIp: '192.168.1.31' });
    const { container, unmount } = render(HostSubnetMap);
    const api = get(activeView)!;
    expect(api.element).toBe(container.querySelector('.lan-map-grid'));
    api.focus();
    expect(document.activeElement).toBe(cellOf(container, '192.168.1.31'));
    expect(api.idealColumnsWidth()).toBeNull();
    expect(api.extraHeight()).toBeGreaterThanOrEqual(0);
    unmount();
    expect(get(activeView)).toBeNull();
  });
});
