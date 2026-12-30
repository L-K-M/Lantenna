// Open/closed state of the Custom Scan dialog, shared by the Scan menu
// command and the dialog component on the page.

import { writable } from 'svelte/store';

export const customScanDialogOpen = writable(false);

export function openCustomScanDialog(): void {
  customScanDialogOpen.set(true);
}

export function closeCustomScanDialog(): void {
  customScanDialogOpen.set(false);
}
