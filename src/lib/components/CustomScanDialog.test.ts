import { fireEvent, render } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { get, writable } from 'svelte/store';
import type { CustomScanState } from '#lib/types.ts';
import type { ScanStoreState } from '#lib/util/scanStore.ts';

const fake = vi.hoisted(() => ({
  store: null as unknown as import('svelte/store').Writable<ScanStoreState>,
  setCustomScan: vi.fn(),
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
      }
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

beforeEach(() => {
  vi.clearAllMocks();
  fake.store.set({ customScan: null } as ScanStoreState);
  closeCustomScanDialog();
});

afterEach(() => {
  closeCustomScanDialog();
});

it('opens with what was used last and validates through the backend', async () => {
  fake.store.set({
    customScan: {
      addresses: '192.168.1.10-50',
      ports: '22, 80, 443',
      summary: { addresses: 41, ports: 3 }
    }
  } as ScanStoreState);
  fake.describeCustomScan.mockResolvedValue({ addresses: 4, ports: 2 });
  const { container } = render(CustomScanDialog);

  openCustomScanDialog();
  await tick();
  const dialog = container.querySelector('dialog')!;
  expect(dialog.hasAttribute('open')).toBe(true);
  expect(input(container, 'lan-custom-addresses').value).toBe('192.168.1.10-50');
  expect(input(container, 'lan-custom-ports').value).toBe('22, 80, 443');

  await fireEvent.input(input(container, 'lan-custom-addresses'), { target: { value: ' 192.168.1.10-12 ' } });
  await fireEvent.input(input(container, 'lan-custom-ports'), { target: { value: ' 22, 80 ' } });
  await fireEvent.submit(container.querySelector('form')!);
  await tick();

  expect(fake.describeCustomScan).toHaveBeenCalledWith({
    addresses: '192.168.1.10-12',
    ports: '22, 80'
  });
  expect(fake.setCustomScan).toHaveBeenCalledWith({
    addresses: '192.168.1.10-12',
    ports: '22, 80',
    summary: { addresses: 4, ports: 2 }
  });
  expect(get(customScanDialogOpen)).toBe(false);
});

it('shows the backend error, stays open, and can be corrected', async () => {
  fake.describeCustomScan.mockRejectedValueOnce('192.168.1.300 is not an address');
  fake.describeCustomScan.mockResolvedValueOnce({ addresses: 1, ports: null });
  const { container } = render(CustomScanDialog);
  openCustomScanDialog();
  await tick();

  await fireEvent.input(input(container, 'lan-custom-addresses'), { target: { value: '192.168.1.300' } });
  await fireEvent.submit(container.querySelector('form')!);
  await tick();

  expect(container.querySelector('[role="alert"]')?.textContent).toBe('192.168.1.300 is not an address');
  expect(fake.setCustomScan).not.toHaveBeenCalled();
  expect(get(customScanDialogOpen)).toBe(true);
  expect(container.querySelector('dialog')!.hasAttribute('open')).toBe(true);

  await fireEvent.input(input(container, 'lan-custom-addresses'), { target: { value: '192.168.1.10' } });
  await fireEvent.submit(container.querySelector('form')!);
  await tick();
  expect(fake.setCustomScan).toHaveBeenCalledWith({
    addresses: '192.168.1.10',
    ports: '',
    summary: { addresses: 1, ports: null }
  });
});

it('Use Defaults clears the custom scan, and Cancel and Escape close without changes', async () => {
  const { container, getByText } = render(CustomScanDialog);
  openCustomScanDialog();
  await tick();

  await fireEvent.click(getByText('Use Defaults'));
  await tick();
  expect(fake.setCustomScan).toHaveBeenCalledWith(null);
  expect(get(customScanDialogOpen)).toBe(false);

  fake.setCustomScan.mockClear();
  openCustomScanDialog();
  await tick();
  await fireEvent.click(getByText('Cancel'));
  await tick();
  expect(fake.setCustomScan).not.toHaveBeenCalled();
  expect(get(customScanDialogOpen)).toBe(false);

  openCustomScanDialog();
  await tick();
  await fireEvent(container.querySelector('dialog')!, new Event('cancel', { cancelable: true }));
  await tick();
  expect(get(customScanDialogOpen)).toBe(false);
});
