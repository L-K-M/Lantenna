import { fireEvent, render } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { get, writable } from 'svelte/store';
import type { CustomScanState } from '#lib/types.ts';
import type { ScanStoreState } from '#lib/util/scanStore.ts';

const fake = vi.hoisted(() => ({
  store: null as unknown as import('svelte/store').Writable<ScanStoreState>,
  setCustomScan: vi.fn(),
  startScan: vi.fn(async () => {}),
  describeCustomScan: vi.fn()
}));

vi.mock('#lib/util/scanStore.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('#lib/util/scanStore.ts')>();
  const { writable } = await import('svelte/store');
  const store = writable({ customScan: null } as ScanStoreState);
  fake.store = store;
  return {
    ...actual,
    scanStore: {
      subscribe: store.subscribe,
      setCustomScan: (value: CustomScanState | null) => {
        fake.setCustomScan(value);
        store.update((state) => ({ ...state, customScan: value }));
      },
      startScan: fake.startScan
    }
  };
});

vi.mock('#lib/tauri.ts', () => ({
  TauriService: { describeCustomScan: fake.describeCustomScan }
}));

import CustomScanDialog from './CustomScanDialog.svelte';
import {
  closeCustomScanDialog,
  customScanDialogOpen,
  openCustomScanDialog
} from '#lib/app/customScanDialog.ts';

function input(container: HTMLElement, id: string): HTMLInputElement {
  return container.querySelector<HTMLInputElement>(`#${id}`)!;
}

function button(name: string): HTMLButtonElement {
  const el = [...document.querySelectorAll<HTMLButtonElement>('.lan-custom-dialog button')].find(
    (button) => button.textContent?.trim() === name
  );
  if (!el) throw new Error(`no button ${name}`);
  return el;
}

beforeEach(() => {
  vi.clearAllMocks();
  fake.store.set({ customScan: null } as ScanStoreState);
  closeCustomScanDialog();
});

afterEach(() => {
  closeCustomScanDialog();
});

it('is an Osmium window with the help texts and no placeholders', async () => {
  const { container } = render(CustomScanDialog);
  openCustomScanDialog();
  await tick();

  expect(container.querySelector('.osm-window .osm-title')?.textContent).toBe('Custom Scan');
  expect(container.querySelector('dialog')?.getAttribute('aria-label')).toBe('Custom Scan');
  expect(button('Scan').classList.contains('osm-default')).toBe(true);
  expect(input(container, 'lan-custom-addresses').hasAttribute('placeholder')).toBe(false);
  expect(input(container, 'lan-custom-ports').hasAttribute('placeholder')).toBe(false);
  expect(container.textContent).toContain(
    'For example 192.168.1.10-50 or 10.0.5.0/24. Leave empty for the whole network.'
  );
  expect(container.textContent).toContain(
    'For example 8123 or 8000-8100, in addition to the ports of the chosen depth.'
  );
  expect(container.querySelector('.lan-custom-intro')).toBeNull();
});

it('Scan takes the values over, closes the dialog and starts a scan at once', async () => {
  fake.store.set({
    customScan: {
      addresses: '192.168.1.10-50',
      ports: '22, 80, 443',
      summary: { addresses: 41, ports: 3, ranges: null }
    }
  } as ScanStoreState);
  fake.describeCustomScan.mockResolvedValue({ addresses: 4, ports: 2, ranges: null });
  const { container } = render(CustomScanDialog);

  openCustomScanDialog();
  await tick();
  const dialog = container.querySelector('dialog')!;
  expect(dialog.hasAttribute('open')).toBe(true);
  expect(input(container, 'lan-custom-addresses').value).toBe('192.168.1.10-50');
  expect(input(container, 'lan-custom-ports').value).toBe('22, 80, 443');

  await fireEvent.input(input(container, 'lan-custom-addresses'), { target: { value: ' 192.168.1.10-12 ' } });
  await fireEvent.input(input(container, 'lan-custom-ports'), { target: { value: ' 22, 80 ' } });
  await fireEvent.click(button('Scan'), { detail: 0 });
  await tick();

  expect(fake.describeCustomScan).toHaveBeenCalledWith({
    addresses: '192.168.1.10-12',
    ports: '22, 80'
  });
  expect(fake.setCustomScan).toHaveBeenCalledWith({
    addresses: '192.168.1.10-12',
    ports: '22, 80',
    summary: { addresses: 4, ports: 2, ranges: null }
  });
  expect(fake.startScan).toHaveBeenCalledTimes(1);
  expect(get(customScanDialogOpen)).toBe(false);
});

it('puts an error under its field, marks it invalid, focuses it and selects its text', async () => {
  fake.describeCustomScan.mockRejectedValueOnce({
    field: 'addresses',
    message: '192.168.1.300 is not an address'
  });
  fake.describeCustomScan.mockRejectedValueOnce({ field: 'ports', message: '70000 is not a port' });
  fake.describeCustomScan.mockResolvedValueOnce({ addresses: 1, ports: null, ranges: null });
  const { container } = render(CustomScanDialog);
  openCustomScanDialog();
  await tick();

  const addresses = input(container, 'lan-custom-addresses');
  const ports = input(container, 'lan-custom-ports');
  await fireEvent.input(addresses, { target: { value: '192.168.1.300' } });
  await fireEvent.click(button('Scan'), { detail: 0 });
  await tick();

  expect(container.querySelector('#lan-custom-addresses-error')?.textContent).toBe(
    '192.168.1.300 is not an address'
  );
  expect(addresses.getAttribute('aria-invalid')).toBe('true');
  expect(ports.getAttribute('aria-invalid')).toBeNull();
  expect(document.activeElement).toBe(addresses);
  expect(addresses.selectionStart).toBe(0);
  expect(addresses.selectionEnd).toBe('192.168.1.300'.length);
  expect(fake.startScan).not.toHaveBeenCalled();

  await fireEvent.input(addresses, { target: { value: '192.168.1.10' } });
  await fireEvent.input(ports, { target: { value: '70000' } });
  await fireEvent.click(button('Scan'), { detail: 0 });
  await tick();

  expect(container.querySelector('#lan-custom-addresses-error')).toBeNull();
  expect(container.querySelector('#lan-custom-ports-error')?.textContent).toBe('70000 is not a port');
  expect(ports.getAttribute('aria-invalid')).toBe('true');
  expect(document.activeElement).toBe(ports);
  expect(ports.selectionStart).toBe(0);
  expect(ports.selectionEnd).toBe('70000'.length);
  expect(fake.setCustomScan).not.toHaveBeenCalled();
  expect(get(customScanDialogOpen)).toBe(true);

  await fireEvent.input(ports, { target: { value: '' } });
  await fireEvent.click(button('Scan'), { detail: 0 });
  await tick();
  expect(fake.setCustomScan).toHaveBeenCalledWith({
    addresses: '192.168.1.10',
    ports: '',
    summary: { addresses: 1, ports: null, ranges: null }
  });
  expect(fake.startScan).toHaveBeenCalledTimes(1);
});

it('Use Defaults clears the custom scan, and Cancel and Escape close without scanning', async () => {
  const { container } = render(CustomScanDialog);
  openCustomScanDialog();
  await tick();

  await fireEvent.click(button('Use Defaults'), { detail: 0 });
  await tick();
  expect(fake.setCustomScan).toHaveBeenCalledWith(null);
  expect(get(customScanDialogOpen)).toBe(false);
  expect(fake.startScan).not.toHaveBeenCalled();

  fake.setCustomScan.mockClear();
  openCustomScanDialog();
  await tick();
  await fireEvent.click(button('Cancel'), { detail: 0 });
  await tick();
  expect(fake.setCustomScan).not.toHaveBeenCalled();
  expect(get(customScanDialogOpen)).toBe(false);
  expect(fake.startScan).not.toHaveBeenCalled();

  openCustomScanDialog();
  await tick();
  await fireEvent(container.querySelector('dialog')!, new Event('cancel', { cancelable: true }));
  await tick();
  expect(get(customScanDialogOpen)).toBe(false);
  expect(fake.startScan).not.toHaveBeenCalled();
});
